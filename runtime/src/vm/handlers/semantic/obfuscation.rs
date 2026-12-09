use rand::{rngs::ThreadRng, Rng};

use crate::vm::{
    bytecode::VMWidth,
    handlers::semantic::{Binary, Flags, Node, Operation, Shift, Statement, Unary, Value},
};

struct Rewriter {
    nodes: Vec<Node>,
    map: Vec<usize>,
    rng: ThreadRng,
    budget: u32,
    depth: u32,
}

const PROBABILITY: f64 = 0.75;

const DEPTH: u32 = 4;

pub(super) fn operation(operation: &Operation) -> Operation {
    let count = operation.nodes.len().max(4) as u32;

    let mut rewriter = Rewriter {
        nodes: Vec::new(),
        map: vec![0; operation.nodes.len()],
        rng: rand::thread_rng(),
        budget: rand::thread_rng().gen_range(count * 2..count * 4),
        depth: 0,
    };

    for (index, node) in operation.nodes.iter().enumerate() {
        rewriter.map[index] = rewriter.rewrite(node);
    }

    let statements = operation
        .statements
        .iter()
        .map(|statement| rewriter.statement(statement))
        .collect();
    let flags = rewriter.flags(&operation.flags);
    let outputs = operation.outputs.as_ref().map(|outputs| {
        outputs
            .iter()
            .map(|&(value, width)| (rewriter.value(value), width))
            .collect()
    });

    Operation {
        nodes: rewriter.nodes,
        statements,
        flags,
        outputs,
    }
}

impl Rewriter {
    fn push(&mut self, node: Node) -> usize {
        let index = self.nodes.len();
        self.nodes.push(node);
        index
    }

    fn value(&self, value: Value) -> Value {
        Value {
            node: self.map[value.node],
            output: value.output,
        }
    }

    fn define(&mut self, node: Node) -> Value {
        Value {
            node: self.emit(node),
            output: 0,
        }
    }

    fn binary(&mut self, operator: Binary, first: Value, second: Value, width: VMWidth) -> Value {
        self.define(Node::Binary(operator, first, second, width))
    }

    fn not(&mut self, value: Value, width: VMWidth) -> Value {
        self.define(Node::Unary(Unary::Not, value, width))
    }

    fn shift(&mut self, operator: Shift, first: Value, second: Value, width: VMWidth) -> Value {
        self.define(Node::Shift(operator, first, second, width))
    }

    fn immediate(&mut self, value: u64) -> Value {
        self.define(Node::Immediate(value))
    }

    fn reconstruct(&self, node: &Node) -> Node {
        match node {
            &Node::Memory(value, width) => Node::Memory(self.value(value), width),
            &Node::Unary(operator, value, width) => Node::Unary(operator, self.value(value), width),
            &Node::Extend(value, width) => Node::Extend(self.value(value), width),
            &Node::PackedByteMask(value, width) => Node::PackedByteMask(self.value(value), width),
            &Node::Reciprocal(value, width) => Node::Reciprocal(self.value(value), width),
            &Node::Binary(operator, first, second, width) => {
                Node::Binary(operator, self.value(first), self.value(second), width)
            }
            &Node::Shift(operator, first, second, width) => {
                Node::Shift(operator, self.value(first), self.value(second), width)
            }
            &Node::Compare(operator, first, second, width) => {
                Node::Compare(operator, self.value(first), self.value(second), width)
            }
            &Node::Bsr(first, second, width) => {
                Node::Bsr(self.value(first), self.value(second), width)
            }
            &Node::WideMul(first, second, width) => {
                Node::WideMul(self.value(first), self.value(second), width)
            }
            &Node::Cpuid(first, second) => Node::Cpuid(self.value(first), self.value(second)),
            &Node::Exchange(first, second, width) => {
                Node::Exchange(self.value(first), self.value(second), width)
            }
            &Node::ExchangeAdd(first, second, width) => {
                Node::ExchangeAdd(self.value(first), self.value(second), width)
            }
            &Node::Shuffle(first, second, width) => {
                Node::Shuffle(self.value(first), self.value(second), width)
            }
            &Node::Unpack(first, second, width) => {
                Node::Unpack(self.value(first), self.value(second), width)
            }
            &Node::Pack(first, second, width) => {
                Node::Pack(self.value(first), self.value(second), width)
            }
            Node::Compose(values, width) => Node::Compose(
                values.iter().map(|&value| self.value(value)).collect(),
                *width,
            ),
            &Node::Insert(vector, scalar, width) => {
                Node::Insert(self.value(vector), self.value(scalar), width)
            }
            &Node::Div(first, second, third, width) => Node::Div(
                self.value(first),
                self.value(second),
                self.value(third),
                width,
            ),
            &Node::CompareExchange(first, second, third, width) => Node::CompareExchange(
                self.value(first),
                self.value(second),
                self.value(third),
                width,
            ),
            &Node::Register(index, width) => Node::Register(self.value(index), width),
            Node::Input(..)
            | Node::Immediate(..)
            | Node::Local(_)
            | Node::Flag(_)
            | Node::Segment
            | Node::SignBit(_)
            | Node::BitSize(_)
            | Node::ByteMask(..)
            | Node::Timestamp
            | Node::LoadVector(_) => node.clone(),
        }
    }

    fn rewrite(&mut self, node: &Node) -> usize {
        let node = self.reconstruct(node);
        self.emit(node)
    }

    fn emit(&mut self, node: Node) -> usize {
        if self.budget == 0 || self.depth >= DEPTH || !self.rng.gen_bool(PROBABILITY) {
            return self.push(node);
        }

        self.depth += 1;
        let index = self.expand(node);
        self.depth -= 1;

        index
    }

    fn expand(&mut self, node: Node) -> usize {
        match node {
            Node::Binary(Binary::Xor, a, b, width) => {
                self.budget -= 1;

                if matches!(width, VMWidth::Lower128 | VMWidth::Lower256) {
                    match self.rng.gen_range(0..2) {
                        0 => {
                            let and = self.binary(Binary::And, a, b, width);
                            let or = self.binary(Binary::Or, a, b, width);
                            self.push(Node::Binary(Binary::AndNot, and, or, width))
                        }
                        _ => {
                            let left = self.binary(Binary::AndNot, b, a, width);
                            let right = self.binary(Binary::AndNot, a, b, width);
                            self.push(Node::Binary(Binary::Or, left, right, width))
                        }
                    }
                } else {
                    match self.rng.gen_range(0..4) {
                        0 => {
                            let or = self.binary(Binary::Or, a, b, width);
                            let and = self.binary(Binary::And, a, b, width);
                            self.push(Node::Binary(Binary::Sub, or, and, width))
                        }
                        1 => {
                            let or = self.binary(Binary::Or, a, b, width);
                            let and = self.binary(Binary::And, a, b, width);
                            let not = self.not(and, width);
                            self.push(Node::Binary(Binary::And, or, not, width))
                        }
                        2 => {
                            let not_b = self.not(b, width);
                            let left = self.binary(Binary::And, a, not_b, width);
                            let not_a = self.not(a, width);
                            let right = self.binary(Binary::And, not_a, b, width);
                            self.push(Node::Binary(Binary::Or, left, right, width))
                        }
                        _ => {
                            let add = self.binary(Binary::Add, a, b, width);
                            let and = self.binary(Binary::And, a, b, width);
                            let one = self.immediate(1);
                            let shifted = self.shift(Shift::Shl, and, one, width);
                            self.push(Node::Binary(Binary::Sub, add, shifted, width))
                        }
                    }
                }
            }
            Node::Binary(Binary::Or, a, b, width) => {
                self.budget -= 1;

                if matches!(width, VMWidth::Lower128 | VMWidth::Lower256) {
                    match self.rng.gen_range(0..2) {
                        0 => {
                            let and = self.binary(Binary::And, a, b, width);
                            let xor = self.binary(Binary::Xor, a, b, width);
                            self.push(Node::Binary(Binary::Xor, and, xor, width))
                        }
                        _ => {
                            let and = self.binary(Binary::AndNot, b, a, width);
                            self.push(Node::Binary(Binary::Or, b, and, width))
                        }
                    }
                } else {
                    match self.rng.gen_range(0..4) {
                        0 => {
                            let not_a = self.not(a, width);
                            let not_b = self.not(b, width);
                            let and = self.binary(Binary::And, not_a, not_b, width);
                            self.push(Node::Unary(Unary::Not, and, width))
                        }
                        1 => {
                            let and = self.binary(Binary::And, a, b, width);
                            let xor = self.binary(Binary::Xor, a, b, width);
                            self.push(Node::Binary(Binary::Add, and, xor, width))
                        }
                        2 => {
                            let not_a = self.not(a, width);
                            let and = self.binary(Binary::And, b, not_a, width);
                            self.push(Node::Binary(Binary::Add, a, and, width))
                        }
                        _ => {
                            let add = self.binary(Binary::Add, a, b, width);
                            let and = self.binary(Binary::And, a, b, width);
                            self.push(Node::Binary(Binary::Sub, add, and, width))
                        }
                    }
                }
            }
            Node::Binary(Binary::And, a, b, width) => {
                self.budget -= 1;

                if matches!(width, VMWidth::Lower128 | VMWidth::Lower256) {
                    match self.rng.gen_range(0..2) {
                        0 => {
                            let or = self.binary(Binary::Or, a, b, width);
                            let xor = self.binary(Binary::Xor, a, b, width);
                            self.push(Node::Binary(Binary::Xor, or, xor, width))
                        }
                        _ => {
                            let and = self.binary(Binary::AndNot, a, b, width);
                            self.push(Node::Binary(Binary::Xor, b, and, width))
                        }
                    }
                } else {
                    match self.rng.gen_range(0..4) {
                        0 => {
                            let not_a = self.not(a, width);
                            let not_b = self.not(b, width);
                            let or = self.binary(Binary::Or, not_a, not_b, width);
                            self.push(Node::Unary(Unary::Not, or, width))
                        }
                        1 => {
                            let or = self.binary(Binary::Or, a, b, width);
                            let xor = self.binary(Binary::Xor, a, b, width);
                            self.push(Node::Binary(Binary::Sub, or, xor, width))
                        }
                        2 => {
                            let not_b = self.not(b, width);
                            let and = self.binary(Binary::And, a, not_b, width);
                            self.push(Node::Binary(Binary::Sub, a, and, width))
                        }
                        _ => {
                            let add = self.binary(Binary::Add, a, b, width);
                            let or = self.binary(Binary::Or, a, b, width);
                            self.push(Node::Binary(Binary::Sub, add, or, width))
                        }
                    }
                }
            }
            Node::Binary(Binary::AndNot, a, b, width) => {
                if matches!(width, VMWidth::Lower128 | VMWidth::Lower256) {
                    self.budget -= 1;

                    match self.rng.gen_range(0..2) {
                        0 => {
                            let or = self.binary(Binary::Or, a, b, width);
                            self.push(Node::Binary(Binary::Xor, or, a, width))
                        }
                        _ => {
                            let and = self.binary(Binary::And, a, b, width);
                            self.push(Node::Binary(Binary::Xor, b, and, width))
                        }
                    }
                } else {
                    self.push(Node::Binary(Binary::AndNot, a, b, width))
                }
            }
            Node::Unary(Unary::Not, a, width) => {
                if matches!(width, VMWidth::Lower128 | VMWidth::Lower256) {
                    self.push(Node::Unary(Unary::Not, a, width))
                } else {
                    self.budget -= 1;

                    match self.rng.gen_range(0..2) {
                        0 => {
                            let zero = self.immediate(0);
                            let negated = self.binary(Binary::Sub, zero, a, width);
                            let one = self.immediate(1);
                            self.push(Node::Binary(Binary::Sub, negated, one, width))
                        }
                        _ => {
                            let mask = self.immediate(u64::MAX);
                            self.push(Node::Binary(Binary::Xor, a, mask, width))
                        }
                    }
                }
            }
            Node::Binary(Binary::Add, a, b, width) => {
                if matches!(width, VMWidth::Lower128 | VMWidth::Lower256) {
                    self.push(Node::Binary(Binary::Add, a, b, width))
                } else {
                    self.budget -= 1;

                    match self.rng.gen_range(0..3) {
                        0 => {
                            let xor = self.binary(Binary::Xor, a, b, width);
                            let and = self.binary(Binary::And, a, b, width);
                            let one = self.immediate(1);
                            let shifted = self.shift(Shift::Shl, and, one, width);
                            self.push(Node::Binary(Binary::Add, xor, shifted, width))
                        }
                        1 => {
                            let or = self.binary(Binary::Or, a, b, width);
                            let and = self.binary(Binary::And, a, b, width);
                            self.push(Node::Binary(Binary::Add, or, and, width))
                        }
                        _ => {
                            let not_b = self.not(b, width);
                            let difference = self.binary(Binary::Sub, a, not_b, width);
                            let one = self.immediate(1);
                            self.push(Node::Binary(Binary::Sub, difference, one, width))
                        }
                    }
                }
            }
            Node::Binary(Binary::Sub, a, b, width) => {
                if matches!(width, VMWidth::Lower128 | VMWidth::Lower256) {
                    self.push(Node::Binary(Binary::Sub, a, b, width))
                } else {
                    self.budget -= 1;

                    match self.rng.gen_range(0..3) {
                        0 => {
                            let not_b = self.not(b, width);
                            let sum = self.binary(Binary::Add, a, not_b, width);
                            let one = self.immediate(1);
                            self.push(Node::Binary(Binary::Add, sum, one, width))
                        }
                        1 => {
                            let zero = self.immediate(0);
                            let negated = self.binary(Binary::Sub, zero, b, width);
                            self.push(Node::Binary(Binary::Add, a, negated, width))
                        }
                        _ => {
                            let xor = self.binary(Binary::Xor, a, b, width);
                            let not_a = self.not(a, width);
                            let and = self.binary(Binary::And, not_a, b, width);
                            let one = self.immediate(1);
                            let shifted = self.shift(Shift::Shl, and, one, width);
                            self.push(Node::Binary(Binary::Sub, xor, shifted, width))
                        }
                    }
                }
            }
            node => self.push(node),
        }
    }

    fn statement(&self, statement: &Statement) -> Statement {
        match statement {
            &Statement::WriteRegister(index, value, width) => {
                Statement::WriteRegister(self.value(index), self.value(value), width)
            }
            &Statement::WriteMemory(address, value, width) => {
                Statement::WriteMemory(self.value(address), self.value(value), width)
            }
            &Statement::StoreMerge(value, width) => Statement::StoreMerge(self.value(value), width),
            &Statement::StoreExtend(value, width) => {
                Statement::StoreExtend(self.value(value), width)
            }
            &Statement::Assign(local, value) => Statement::Assign(local, self.value(value)),
            &Statement::Read(local, width) => Statement::Read(local, width),
            &Statement::Advance(value) => Statement::Advance(self.value(value)),
            &Statement::Drop(value) => Statement::Drop(self.value(value)),
            Statement::Loop(counter, body) => Statement::Loop(
                *counter,
                body.iter()
                    .map(|statement| self.statement(statement))
                    .collect(),
            ),
            Statement::Select(selector, arms) => Statement::Select(
                self.value(*selector),
                arms.iter()
                    .map(|(keys, body)| {
                        (
                            keys.clone(),
                            body.iter()
                                .map(|statement| self.statement(statement))
                                .collect(),
                        )
                    })
                    .collect(),
            ),
            Statement::When(condition, body) => Statement::When(
                self.value(*condition),
                body.iter()
                    .map(|statement| self.statement(statement))
                    .collect(),
            ),
            Statement::Calls(selector, targets) => {
                Statement::Calls(self.value(*selector), targets.clone())
            }
        }
    }

    fn flags(&self, flags: &Flags) -> Flags {
        match flags {
            Flags::Never => Flags::Never,
            Flags::Always(values) => Flags::Always(
                values
                    .iter()
                    .map(|&(flag, value)| (flag, self.value(value)))
                    .collect(),
            ),
            Flags::When(condition, values) => Flags::When(
                self.value(*condition),
                values
                    .iter()
                    .map(|&(flag, value)| (flag, self.value(value)))
                    .collect(),
            ),
        }
    }
}
