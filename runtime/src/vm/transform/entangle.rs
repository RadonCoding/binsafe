use rand::RngCore;

use crate::runtime::Runtime;
use crate::vm::bytecode::Phase;
use crate::vm::encoders::{Depth, Encode};
use crate::vm::transform::Transform;

/// Mints a random key per scratch-stack edge and writes it into both ends so only the matched consumer decodes the producer.
pub(crate) struct Entangle;

impl Transform for Entangle {
    fn phase(&self) -> Phase {
        Phase::Entangle
    }

    fn run(
        &self,
        _rt: &mut Runtime,
        mut operations: Vec<Box<dyn Encode>>,
        rng: &mut dyn rand::RngCore,
    ) -> Vec<Box<dyn Encode>> {
        walk(&mut operations, rng);
        operations
    }
}

/// Recurses into children before entangling each level so inner edges pair within their own scratch scope.
fn walk(operations: &mut Vec<Box<dyn Encode>>, rng: &mut dyn RngCore) {
    for operation in operations.iter_mut() {
        if let Some(children) = operation.children_mut() {
            walk(children, rng);
        }
    }

    entangle(operations, rng);
}

/// Pairs producers with consumers, minting a key per edge and dropping edges across unbalanced barriers.
fn entangle(operations: &mut [Box<dyn Encode>], rng: &mut dyn RngCore) {
    let mut stack = Vec::<(usize, usize)>::new();

    for index in 0..operations.len() {
        if operations[index].keys().is_none() {
            if operations[index].depth() != 0 {
                stack.clear();
            }

            continue;
        }

        let consumes = operations[index].consumes() as usize;
        let produces = operations[index].produces() as usize;

        for input in (0..consumes).rev() {
            if let Some((producer, output)) = stack.pop() {
                let key = rng.next_u64();
                let base = operations[producer].consumes() as usize;
                write(&mut operations[producer], base + output, key);
                write(&mut operations[index], input, key);
            }
        }

        for output in 0..produces {
            stack.push((index, output));
        }
    }
}

/// Writes `key` into the [`Encode`]'s `slot`-th key, materializing an identity buffer first.
fn write(operation: &mut Box<dyn Encode>, slot: usize, key: u64) {
    let count = (operation.consumes() + operation.produces()) as usize;
    operation.keys().unwrap().write(slot, count, key);
}
