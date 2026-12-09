use std::collections::HashSet;

use iced_x86::code_asm::CodeLabel;

use crate::vm::bytecode::{Flag, VMWidth};

mod allocator;
pub mod builder;
pub mod compiler;
mod obfuscation;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unary {
    Not,
    Parity,
    Tzcnt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Binary {
    Add,
    Sub,
    Mul,
    Div,
    And,
    Or,
    Xor,
    AndNot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Shift {
    Shl,
    Shr,
    Sar,
    Rol,
    Ror,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Compare {
    Equal,
    LessThan,
    GreaterThan,
    BitSet,
    PackedByteEqual,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Value {
    node: usize,
    output: usize,
}

#[derive(Debug, Clone)]
pub(crate) enum Node {
    Input(usize, VMWidth),
    Immediate(u64),
    Register(Value, VMWidth),
    Local(usize),
    Flag(Flag),
    Segment,
    SignBit(VMWidth),
    BitSize(VMWidth),
    ByteMask(usize, VMWidth),
    Memory(Value, VMWidth),
    Unary(Unary, Value, VMWidth),
    Binary(Binary, Value, Value, VMWidth),
    Shift(Shift, Value, Value, VMWidth),
    Compare(Compare, Value, Value, VMWidth),
    Bsr(Value, Value, VMWidth),
    Extend(Value, VMWidth),
    WideMul(Value, Value, VMWidth),
    Div(Value, Value, Value, VMWidth),
    Cpuid(Value, Value),
    Timestamp,
    Exchange(Value, Value, VMWidth),
    ExchangeAdd(Value, Value, VMWidth),
    CompareExchange(Value, Value, Value, VMWidth),
    LoadVector(VMWidth),
    PackedByteMask(Value, VMWidth),
    Shuffle(Value, Value, VMWidth),
    Unpack(Value, Value, VMWidth),
    Pack(Value, Value, VMWidth),
    Compose(Vec<Value>, VMWidth),
    Insert(Value, Value, VMWidth),
    Reciprocal(Value, VMWidth),
}

#[derive(Debug, Clone)]
enum Statement {
    WriteRegister(Value, Value, VMWidth),
    WriteMemory(Value, Value, VMWidth),
    StoreMerge(Value, VMWidth),
    StoreExtend(Value, VMWidth),
    Assign(usize, Value),
    Read(usize, VMWidth),
    Advance(Value),
    Drop(Value),
    Loop(usize, Vec<Statement>),
    Select(Value, Vec<(Vec<u64>, Vec<Statement>)>),
    When(Value, Vec<Statement>),
    Calls(Value, Vec<CodeLabel>),
}

#[derive(Debug, Clone)]
enum Flags {
    Never,
    Always(Vec<(Flag, Value)>),
    When(Value, Vec<(Flag, Value)>),
}

#[derive(Debug)]
struct Operation {
    nodes: Vec<Node>,
    statements: Vec<Statement>,
    flags: Flags,
    outputs: Option<Vec<(Value, VMWidth)>>,
}

#[derive(Debug)]
pub struct Program {
    widths: &'static [VMWidth],
    variants: Vec<Operation>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Slot {
    Input(usize),
    Flags,
    Local(usize),
    Node(usize),
    Key(usize),
    Temporary(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reference {
    Value(Slot),
    Immediate(i64),
}

impl Node {
    fn results(&self) -> usize {
        match self {
            Node::Cpuid(..) => 4,
            Node::WideMul(..) | Node::Div(..) | Node::Timestamp | Node::ExchangeAdd(..) => 2,
            _ => 1,
        }
    }

    fn operands(&self) -> Vec<Value> {
        match self {
            Node::Input(..)
            | Node::Immediate(..)
            | Node::Local(_)
            | Node::Flag(_)
            | Node::Segment
            | Node::SignBit(_)
            | Node::BitSize(_)
            | Node::ByteMask(..)
            | Node::Timestamp
            | Node::LoadVector(_) => vec![],
            &Node::Register(value, _)
            | &Node::Memory(value, _)
            | &Node::Unary(_, value, _)
            | &Node::Extend(value, _)
            | &Node::PackedByteMask(value, _)
            | &Node::Reciprocal(value, _) => vec![value],
            &Node::Binary(_, first, second, _)
            | &Node::Shift(_, first, second, _)
            | &Node::Compare(_, first, second, _)
            | &Node::Bsr(first, second, _)
            | &Node::WideMul(first, second, _)
            | &Node::Cpuid(first, second)
            | &Node::Exchange(first, second, _)
            | &Node::ExchangeAdd(first, second, _)
            | &Node::Shuffle(first, second, _)
            | &Node::Unpack(first, second, _)
            | &Node::Pack(first, second, _)
            | &Node::Insert(first, second, _) => vec![first, second],
            &Node::Div(first, second, third, _)
            | &Node::CompareExchange(first, second, third, _) => {
                vec![first, second, third]
            }
            Node::Compose(values, _) => values.clone(),
        }
    }
}

impl Operation {
    fn operands(&self) -> usize {
        let mut value = 0;
        for node in &self.nodes {
            if let &Node::Input(index, _) = node {
                value = value.max(index + 1);
            }
        }
        value
    }

    fn locals(&self) -> usize {
        let mut value = 0;

        for node in &self.nodes {
            if let &Node::Local(index) = node {
                value = value.max(index + 1);
            }
        }

        fn walk(statements: &[Statement], value: &mut usize) {
            for statement in statements {
                match statement {
                    &Statement::Assign(index, _) | &Statement::Read(index, _) => {
                        *value = (*value).max(index + 1)
                    }
                    Statement::Loop(counter, body) => {
                        *value = (*value).max(counter + 1);
                        walk(body, value);
                    }
                    Statement::When(_, body) => walk(body, value),
                    Statement::Select(_, arms) => {
                        for (_, body) in arms {
                            walk(body, value);
                        }
                    }
                    _ => {}
                }
            }
        }

        walk(&self.statements, &mut value);
        value
    }

    fn nodes(&self) -> usize {
        self.nodes
            .iter()
            .filter(|node| node.results() > 1)
            .map(Node::results)
            .sum()
    }

    fn result(&self, value: Value) -> usize {
        let node = &self.nodes[value.node];
        match node {
            Node::Input(..)
            | Node::Immediate(..)
            | Node::SignBit(_)
            | Node::BitSize(_)
            | Node::ByteMask(..) => 0,
            _ if node.results() > 1 => 0,
            _ => 1,
        }
    }

    fn pressure(&self, value: Value, done: &mut HashSet<usize>) -> usize {
        let node = &self.nodes[value.node];

        if node.results() > 1 && !done.insert(value.node) {
            return 0;
        }

        let mut held = 0;
        let mut peak = 0;

        for operand in node.operands() {
            peak = peak.max(held + self.pressure(operand, done));
            held += self.result(operand);
        }

        peak.max(held).max(self.result(value))
    }

    fn sequence(&self, values: &[Value], done: &mut HashSet<usize>) -> usize {
        let mut held = 0;
        let mut peak = 0;

        for &value in values {
            peak = peak.max(held + self.pressure(value, done));
            held += self.result(value);
        }

        peak.max(held)
    }

    fn block(&self, statements: &[Statement], done: &mut HashSet<usize>) -> usize {
        let mut peak = 0;

        for statement in statements {
            let mut current = self.sequence(&statement.values(), done);

            current = current.max(match statement {
                Statement::Loop(_, body) | Statement::When(_, body) => self.block(body, done),
                Statement::Select(_, arms) => arms
                    .iter()
                    .map(|(_, body)| self.block(body, done))
                    .max()
                    .unwrap_or(0),
                _ => 0,
            });

            peak = peak.max(current);
        }

        peak
    }

    fn temporaries(&self) -> usize {
        let mut done = HashSet::new();

        let mut peak = self.block(&self.statements, &mut done);

        for &(_, value) in self.flags.values() {
            peak = peak.max(self.pressure(value, &mut done));
        }

        if let Some(&condition) = self.flags.condition() {
            peak = peak.max(self.pressure(condition, &mut done));
        }

        if let Some(outputs) = &self.outputs {
            for &(value, _) in outputs {
                peak = peak.max(self.pressure(value, &mut done));
            }
        }

        peak
    }
}

impl Statement {
    fn values(&self) -> Vec<Value> {
        match self {
            &Statement::WriteMemory(first, second, _)
            | &Statement::WriteRegister(first, second, _) => {
                vec![first, second]
            }
            &Statement::Assign(_, value)
            | &Statement::Advance(value)
            | &Statement::StoreMerge(value, _)
            | &Statement::StoreExtend(value, _)
            | &Statement::Drop(value) => vec![value],
            &Statement::Select(selector, _)
            | &Statement::When(selector, _)
            | &Statement::Calls(selector, _) => vec![selector],
            Statement::Loop(..) | Statement::Read(..) => vec![],
        }
    }
}

impl Flags {
    fn values(&self) -> &[(Flag, Value)] {
        match self {
            Flags::Never => &[],
            Flags::Always(values) | Flags::When(_, values) => values,
        }
    }

    fn condition(&self) -> Option<&Value> {
        match self {
            Flags::Never | Flags::Always(_) => None,
            Flags::When(condition, _) => Some(condition),
        }
    }

    fn is_empty(&self) -> bool {
        self.values().is_empty()
    }
}
