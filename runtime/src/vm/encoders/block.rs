use crate::runtime::Runtime;
use std::any::Any;

use crate::vm::bytecode::{self, Expression, VMAction, VMCode, VMWidth};
use crate::vm::encoders::branch::Branch;
use crate::vm::encoders::label::Label;
use crate::vm::encoders::load_immediate::LoadImmediate;
use crate::vm::encoders::{Effect, Encode};

#[derive(Debug)]
pub struct Block {
    body: Vec<Box<dyn Encode>>,
    pub jumps: Vec<Jump>,
}

#[derive(Debug)]
pub struct Jump {
    pub source: Label,
    pub destination: Target,
}

#[derive(Debug)]
pub enum Target {
    Label(Label),
    End,
}

impl Block {
    pub fn new(body: Vec<Box<dyn Encode>>, jumps: Vec<Jump>) -> Self {
        Self { body, jumps }
    }

    pub fn skip(predicate: Expression, mut body: Vec<Box<dyn Encode>>) -> Block {
        let source = Label::source();

        body.insert(0, Box::new(source));
        body.insert(
            1,
            Box::new(LoadImmediate {
                width: VMWidth::SLower8,
                source: vec![0],
                keys: Default::default(),
            }),
        );
        body.insert(2, Box::new(Branch::when(VMAction::Skip, predicate)));

        let jumps = vec![Jump {
            source,
            destination: Target::End,
        }];

        Self::new(body, jumps)
    }

    fn indices(&self, label: usize) -> Option<(usize, usize)> {
        let index = self.body.iter().position(|operation| {
            operation
                .as_any()
                .downcast_ref::<Label>()
                .map_or(false, |l| l.id() == label)
        })?;

        let mut stack = Vec::new();

        for i in index + 1..self.body.len() {
            let operation = &self.body[i];

            let consumes = operation.consumes() as usize;

            if operation.as_any().downcast_ref::<Branch>().is_some() {
                return Some((stack[stack.len() - consumes], i));
            }

            for _ in 0..consumes {
                stack.pop();
            }

            for _ in 0..operation.produces() {
                stack.push(i);
            }
        }

        unreachable!()
    }
}

impl Encode for Block {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }

    fn code(&self) -> Option<VMCode> {
        None
    }

    fn encode(&self, rt: &mut Runtime) -> Vec<u8> {
        bytecode::assemble(rt, &self.body)
    }

    fn size(&self, rt: &mut Runtime) -> usize {
        self.body.iter().map(|op| op.size(rt)).sum()
    }

    fn reads(&self) -> Vec<Effect> {
        self.body.iter().flat_map(|op| op.reads()).collect()
    }

    fn writes(&self) -> Vec<Effect> {
        self.body.iter().flat_map(|op| op.writes()).collect()
    }

    fn consumes(&self) -> i32 {
        self.body.iter().map(|op| op.consumes()).sum()
    }

    fn produces(&self) -> i32 {
        self.body.iter().map(|op| op.produces()).sum()
    }

    fn children_ref(&self) -> Option<&[Box<dyn Encode>]> {
        Some(&self.body)
    }

    fn children_mut(&mut self) -> Option<&mut Vec<Box<dyn Encode>>> {
        Some(&mut self.body)
    }

    fn seal(&mut self, rt: &mut Runtime, transform: &mut dyn FnMut(&mut [u8], usize)) {
        let mut jumps = Vec::with_capacity(self.jumps.len());

        for jump in &self.jumps {
            let Some((load_index, branch_index)) = self.indices(jump.source.id()) else {
                continue;
            };

            let destination = match &jump.destination {
                Target::Label(label) => self.body.iter().position(|operation| {
                    operation
                        .as_any()
                        .downcast_ref::<Label>()
                        .map_or(false, |target| target.id() == label.id())
                }),
                Target::End => None,
            };

            jumps.push((load_index, branch_index, destination));
        }

        let mut changed = true;

        while changed {
            changed = false;

            let positions = offsets(rt, &self.body);

            for &(load_index, branch_index, destination) in &jumps {
                let destination = destination.map_or(positions[self.body.len()], |i| positions[i]);
                let offset = destination as isize - positions[branch_index + 1] as isize;

                let load = self.body[load_index]
                    .as_any_mut()
                    .downcast_mut::<LoadImmediate>()
                    .unwrap();

                let width = match load.width {
                    VMWidth::SLower8 if i8::try_from(offset).is_err() => Some(VMWidth::SLower16),
                    VMWidth::SLower16 if i16::try_from(offset).is_err() => Some(VMWidth::SLower32),
                    _ => None,
                };

                if let Some(width) = width {
                    load.width = width.clone();
                    load.source = match width {
                        VMWidth::SLower8 => vec![0],
                        VMWidth::SLower16 => vec![0, 0],
                        VMWidth::SLower32 => vec![0, 0, 0, 0],
                        _ => unreachable!(),
                    };
                    changed = true;
                }
            }
        }

        let positions = offsets(rt, &self.body);

        for &(load_index, branch_index, destination) in &jumps {
            let destination = destination.map_or(positions[self.body.len()], |i| positions[i]);
            let offset = destination as isize - positions[branch_index + 1] as isize;

            let load = self.body[load_index]
                .as_any_mut()
                .downcast_mut::<LoadImmediate>()
                .unwrap();

            let mut source = match load.width {
                VMWidth::SLower8 => (offset as i8).to_le_bytes().to_vec(),
                VMWidth::SLower16 => (offset as i16).to_le_bytes().to_vec(),
                VMWidth::SLower32 => (offset as i32).to_le_bytes().to_vec(),
                _ => unreachable!(),
            };

            transform(&mut source, load_index);

            load.source = source;
        }
    }
}

fn offsets(rt: &mut Runtime, body: &[Box<dyn Encode>]) -> Vec<usize> {
    let mut offsets = Vec::with_capacity(body.len() + 1);
    let mut accumulator = 0;

    offsets.push(0);

    for operation in body {
        accumulator += operation.size(rt);
        offsets.push(accumulator);
    }

    offsets
}
