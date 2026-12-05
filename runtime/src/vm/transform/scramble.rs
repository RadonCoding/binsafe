use std::mem;

use rand::seq::SliceRandom;
use rand::{Rng, RngCore};

use crate::mapper::Mapper;
use crate::runtime::Runtime;
use crate::vm::bytecode::VMWidth;
use crate::vm::encoders::block::{Block, Jump, Target};
use crate::vm::encoders::branch::Branch;
use crate::vm::encoders::label::Label;
use crate::vm::encoders::load_immediate::LoadImmediate;
use crate::vm::encoders::Encode;
use crate::vm::transform::{atomize, Phase, Transform};

/// Shuffles the physical order of atoms by chaining them in execution order through signed-offset [`Jcc`]s.
pub struct Scramble;

impl Transform for Scramble {
    fn phase(&self) -> Phase {
        Phase::Scramble
    }

    fn run(
        &self,
        rt: &mut Runtime,
        mut operations: Vec<Box<dyn Encode>>,
        rng: &mut dyn RngCore,
    ) -> Vec<Box<dyn Encode>> {
        walk(&mut rt.mapper, &mut operations, true, rng);

        operations
    }
}

/// Recurses into existing blocks and scrambles the current level.
fn walk(
    mapper: &mut Mapper,
    operations: &mut Vec<Box<dyn Encode>>,
    wrap: bool,
    rng: &mut dyn RngCore,
) {
    for operation in operations.iter_mut() {
        let block = operation.as_any_mut().downcast_mut::<Block>();

        let wrap = block.is_none();

        if let Some(block) = block {
            reorder(mapper, block, rng);
        }

        if let Some(children) = operation.children_mut() {
            walk(mapper, children, wrap, rng);
        }
    }

    if wrap {
        let mut block = Block::new(mem::take(operations), vec![]);
        reorder(mapper, &mut block, rng);
        operations.push(Box::new(block));
    }
}

/// Atomizes and chains a [`Block`]'s children, rewriting it in place.
fn reorder(mapper: &mut Mapper, block: &mut Block, rng: &mut dyn RngCore) {
    let mut atoms = atomize(mem::take(block.children_mut().unwrap()));

    if atoms.len() > 1 {
        block.jumps.extend(chain(mapper, &mut atoms, rng));
    }

    *block.children_mut().unwrap() = atoms.into_iter().flatten().collect();
}

/// Places atoms in physical order with a [`Jump`] chain, falling through where order already agrees.
fn chain(
    mapper: &mut Mapper,
    atoms: &mut Vec<Vec<Box<dyn Encode>>>,
    rng: &mut dyn RngCore,
) -> Vec<Jump> {
    let count = atoms.len();

    let mut groups = Vec::new();

    let mut group = Vec::new();

    for i in 0..count {
        group.push(i);

        if i + 1 == count || rng.gen() {
            groups.push(mem::take(&mut group));
        }
    }

    let end = groups.pop().unwrap();
    groups.shuffle(&mut *rng);
    groups.push(end);

    let order = groups.into_iter().flatten().collect::<Vec<usize>>();

    let mut anchors = vec![None; count];

    for (i, atom) in atoms.iter().enumerate() {
        anchors[i] = atom
            .first()
            .and_then(|op| op.as_any().downcast_ref::<Label>())
            .copied();
    }

    let mut reordered = Vec::with_capacity(count);

    for &i in &order {
        reordered.push(mem::take(&mut atoms[i]));
    }

    *atoms = reordered;

    for (k, &i) in order.iter().enumerate() {
        if anchors[i].is_none() {
            let anchor = Label::destination();
            anchors[i] = Some(anchor);
            atoms[k].insert(0, Box::new(anchor));
        }
    }

    let mut pending = Vec::with_capacity(count - 1);

    if order[0] != 0 {
        let (source, procedure) = placeholder(mapper, false);
        atoms[0].splice(0..0, procedure);
        pending.push((source, Some(0)));
    }

    for (k, &i) in order.iter().enumerate() {
        let successor = (i + 1 < count).then_some(i + 1);

        let fallthrough = successor
            .map(|next| k + 1 < count && order[k + 1] == next)
            .unwrap_or(false);

        if successor.is_none() {
            continue;
        }

        let (source, procedure) = placeholder(mapper, fallthrough);

        atoms[k].extend(procedure);

        let successor = if fallthrough {
            Some(rng.gen_range(0..count))
        } else {
            successor
        };

        pending.push((source, successor));
    }

    pending
        .into_iter()
        .map(|(source, successor)| Jump {
            source,
            destination: match successor {
                Some(index) => Target::Label(anchors[index].unwrap()),
                None => Target::End,
            },
        })
        .collect()
}

/// Placeholder signed-offset [`LoadImmediate`] paired with a [`Jcc`] and [`Block::seal`] rewrites the offset bytes, skipping if `fallthrough` else never taken.
fn placeholder(
    mapper: &mut crate::mapper::Mapper,
    fallthrough: bool,
) -> (Label, Vec<Box<dyn Encode>>) {
    let source = Label::source();

    let mut procedure = Vec::<Box<dyn Encode>>::new();
    procedure.push(Box::new(source));
    procedure.push(Box::new(LoadImmediate {
        width: VMWidth::SLower8,
        source: vec![0],
        keys: Default::default(),
    }));
    procedure.push(Box::new(if fallthrough {
        Branch::fallthrough(mapper)
    } else {
        Branch::skip(mapper)
    }));

    (source, procedure)
}
