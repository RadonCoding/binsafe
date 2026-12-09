use crate::runtime::Runtime;
use std::any::Any;
use std::slice;

use crate::mapper::Mapper;
use crate::vm::bytecode::{Expression, VMAction, VMCode, VMExpression, VMRegister};
use crate::vm::encoders::{Effect, Encode, Keys};

/// Number of expression registers the branch handler exposes.
pub(crate) const VARIABLES: u8 = 6;

#[derive(Debug, Clone, Copy)]
struct Instruction {
    operation: VMExpression,
    destination: u8,
    first: u8,
    second: u8,
    immediate: u64,
}

#[derive(Debug)]
pub struct Branch {
    pub action: VMAction,
    pub predicate: Expression,
    pub keys: Keys,
    program: Option<Vec<Instruction>>,
}

impl Branch {
    pub fn when(action: VMAction, predicate: Expression) -> Self {
        Self {
            action,
            predicate,
            keys: Default::default(),
            program: None,
        }
    }

    pub(crate) fn jump() -> Self {
        Self::when(VMAction::Jump, Expression::tautology())
    }

    pub fn call() -> Self {
        Self::when(VMAction::Call, Expression::tautology())
    }

    pub fn skip() -> Self {
        Self::when(VMAction::Skip, Expression::tautology())
    }

    pub(crate) fn fallthrough() -> Self {
        Self::when(VMAction::Skip, Expression::contradiction())
    }
}

fn operands(expression: &Expression) -> Option<(&Expression, &Expression)> {
    match expression {
        Expression::And(first, second)
        | Expression::Or(first, second)
        | Expression::Xor(first, second)
        | Expression::Add(first, second)
        | Expression::Sub(first, second)
        | Expression::Mul(first, second)
        | Expression::Shl(first, second)
        | Expression::Shr(first, second) => Some((first, second)),
        _ => None,
    }
}

pub(crate) fn registers(expression: &Expression) -> u8 {
    match expression {
        Expression::Flag(_) | Expression::Register(_) | Expression::Immediate(_) => 1,
        Expression::Inv(inner) | Expression::Not(inner) => registers(inner),
        _ => {
            let (first, second) = operands(expression).unwrap();
            registers(first).max(1 + registers(second))
        }
    }
}

fn operation(expression: &Expression) -> VMExpression {
    match expression {
        Expression::And(..) => VMExpression::And,
        Expression::Or(..) => VMExpression::Or,
        Expression::Xor(..) => VMExpression::Xor,
        Expression::Add(..) => VMExpression::Add,
        Expression::Sub(..) => VMExpression::Sub,
        Expression::Mul(..) => VMExpression::Mul,
        Expression::Shl(..) => VMExpression::Shl,
        Expression::Shr(..) => VMExpression::Shr,
        _ => unreachable!(),
    }
}

fn lower(
    expression: &Expression,
    destination: u8,
    mapper: &mut Mapper,
    program: &mut Vec<Instruction>,
) {
    match expression {
        Expression::Flag(flag) => {
            let index = mapper.index(*flag);

            program.push(Instruction {
                operation: VMExpression::Flag,
                destination,
                first: index,
                second: 0,
                immediate: 0,
            });
        }
        Expression::Register(register) => program.push(Instruction {
            operation: VMExpression::Register,
            destination,
            first: mapper.index(*register),
            second: 0,
            immediate: 0,
        }),
        Expression::Immediate(value) => program.push(Instruction {
            operation: VMExpression::Immediate,
            destination,
            first: 0,
            second: 0,
            immediate: *value,
        }),
        Expression::Inv(inner) => {
            lower(inner, destination, mapper, program);

            program.push(Instruction {
                operation: VMExpression::Inv,
                destination,
                first: destination,
                second: 0,
                immediate: 0,
            });
        }
        Expression::Not(inner) => {
            lower(inner, destination, mapper, program);

            program.push(Instruction {
                operation: VMExpression::Not,
                destination,
                first: destination,
                second: 0,
                immediate: 0,
            });
        }
        _ => {
            let (first, second) = operands(expression).unwrap();

            lower(first, destination, mapper, program);
            lower(second, destination + 1, mapper, program);

            program.push(Instruction {
                operation: operation(expression),
                destination,
                first: destination,
                second: destination + 1,
                immediate: 0,
            });
        }
    }
}

fn flatten(predicate: &Expression, mapper: &mut Mapper) -> Vec<Instruction> {
    let mut program = Vec::new();

    lower(predicate, 0, mapper, &mut program);

    program
}

impl Encode for Branch {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }

    fn code(&self) -> Option<VMCode> {
        Some(VMCode::Branch)
    }

    fn encode(&self, rt: &mut Runtime) -> Vec<u8> {
        let mut bytes = self
            .keys
            .bytes((self.consumes() + self.produces()) as usize);
        bytes.push(rt.mapper.index(self.action));

        let program = match &self.program {
            Some(program) => program.clone(),
            None => flatten(&self.predicate, &mut rt.mapper),
        };

        bytes.push(program.len() as u8);

        for instruction in &program {
            bytes.push(rt.mapper.index(instruction.operation));
            bytes.push(instruction.destination);

            match instruction.operation {
                VMExpression::Immediate => {
                    bytes.extend_from_slice(&instruction.immediate.to_le_bytes())
                }
                VMExpression::Flag
                | VMExpression::Register
                | VMExpression::Inv
                | VMExpression::Not => bytes.push(instruction.first),
                _ => {
                    bytes.push(instruction.first);
                    bytes.push(instruction.second);
                }
            }
        }

        bytes
    }

    fn keys(&mut self) -> Option<&mut Keys> {
        Some(&mut self.keys)
    }

    fn reads(&self) -> Vec<super::Effect> {
        vec![
            Effect::Register(VMRegister::Flags),
            Effect::Register(VMRegister::VImmAdd),
            Effect::Register(VMRegister::VImmMul),
        ]
    }

    fn writes(&self) -> Vec<super::Effect> {
        match self.action {
            VMAction::Skip => vec![],
            _ => vec![Effect::Register(VMRegister::NBranch)],
        }
    }

    fn consumes(&self) -> i32 {
        1
    }

    fn produces(&self) -> i32 {
        0
    }

    fn is_branch(&self) -> bool {
        true
    }

    fn seal(&mut self, rt: &mut Runtime, transform: &mut dyn FnMut(&mut [u8], usize)) {
        let mut program = flatten(&self.predicate, &mut rt.mapper);

        for instruction in &mut program {
            transform(slice::from_mut(&mut instruction.destination), 0);

            match instruction.operation {
                VMExpression::Immediate => {
                    let mut source = instruction.immediate.to_le_bytes();
                    transform(&mut source, 0);
                    instruction.immediate = u64::from_le_bytes(source);
                }
                VMExpression::Flag
                | VMExpression::Register
                | VMExpression::Inv
                | VMExpression::Not => transform(slice::from_mut(&mut instruction.first), 0),
                _ => {
                    transform(slice::from_mut(&mut instruction.first), 0);
                    transform(slice::from_mut(&mut instruction.second), 0);
                }
            }
        }

        self.program = Some(program);

        let count = (self.consumes() + self.produces()) as usize;
        self.keys.seal(count, transform);
    }
}
