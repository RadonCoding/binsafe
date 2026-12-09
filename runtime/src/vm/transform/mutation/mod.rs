pub mod branch;

use std::cell::RefCell;
use std::mem;
use std::rc::Rc;

use crate::runtime::Runtime;
use crate::vm::bytecode::Expression;
use crate::vm::encoders::branch::Branch;
use crate::vm::encoders::Encode;
use crate::vm::transform::immediate::{Node, Schedule};
use crate::vm::transform::mutation::branch::ground;
use crate::vm::transform::{Phase, Transform};

pub(crate) struct Mutation {
    pub schedule: Rc<RefCell<Schedule>>,
}

impl Transform for Mutation {
    fn phase(&self) -> Phase {
        Phase::Mutation
    }

    fn run(
        &self,
        _rt: &mut Runtime,
        operations: Vec<Box<dyn Encode>>,
        rng: &mut dyn rand::RngCore,
    ) -> Vec<Box<dyn Encode>> {
        let mut operations = operations;

        let schedule = self.schedule.borrow();

        rewrite(&mut operations, &schedule.nodes, rng);

        operations
    }
}

/// Inflates and grounds each planned branch predicate.
fn rewrite(operations: &mut [Box<dyn Encode>], nodes: &[Node], rng: &mut dyn rand::RngCore) {
    for node in nodes {
        match node {
            Node::Block {
                index, children, ..
            } => {
                if let Some(body) = operations[*index].children_mut() {
                    rewrite(body, children, rng);
                }
            }
            Node::Leaf {
                index,
                addend,
                multiplier,
                branch: true,
            } => {
                if let Some(branch) = operations[*index].as_any_mut().downcast_mut::<Branch>() {
                    let predicate =
                        mem::replace(&mut branch.predicate, Expression::contradiction());

                    branch.predicate = ground(predicate, *addend, *multiplier, &mut *rng);
                }
            }
            _ => {}
        }
    }
}
