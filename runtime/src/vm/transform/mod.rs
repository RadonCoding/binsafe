use std::collections::HashSet;
use std::mem;

use crate::runtime::Runtime;
use crate::vm::bytecode::{VMRegister, VMWidth};
use crate::vm::encoders::store_register::StoreRegister;
use crate::vm::encoders::Depth;
use crate::vm::{
    bytecode::Phase,
    encoders::{Effect, Encode},
};

pub mod entangle;
pub mod fuse;
pub mod immediate;
pub mod mutation;
pub mod peephole;
pub mod permute;
pub mod scramble;

pub trait Transform {
    fn phase(&self) -> Phase;

    fn run(
        &self,
        rt: &mut Runtime,
        operations: Vec<Box<dyn Encode>>,
        rng: &mut dyn rand::RngCore,
    ) -> Vec<Box<dyn Encode>>;
}

/// Groups operations into depth-balanced atoms, appending any trailing unbalanced run as a final atom.
pub fn atomize(operations: Vec<Box<dyn Encode>>) -> Vec<Vec<Box<dyn Encode>>> {
    let mut atoms = Vec::new();
    let mut current = Vec::new();
    let mut depth = 0;

    for operation in operations {
        let label = operation.is_source() || operation.is_destination();

        depth += operation.depth();

        current.push(operation);

        if depth == 0 && !label {
            atoms.push(mem::take(&mut current));
        }
    }

    if !current.is_empty() {
        atoms.push(current);
    }

    atoms
}

/// Atomizes `operations` into depth-balanced atoms, collapsing into one if the sequence is unbalanced.
pub fn collapse(operations: Vec<Box<dyn Encode>>) -> Vec<Vec<Box<dyn Encode>>> {
    let mut atoms = atomize(operations);

    if atoms.len() <= 1 {
        return atoms;
    }

    let single = atoms.drain(..).flatten().collect();

    vec![single]
}

/// Recursively descends into [`Encode::children_mut`], applying `f` to each level after its children have been processed.
pub fn descend<F>(operations: &mut Vec<Box<dyn Encode>>, mut f: F)
where
    F: FnMut(&mut Vec<Box<dyn Encode>>),
{
    fn go<F: FnMut(&mut Vec<Box<dyn Encode>>)>(operations: &mut Vec<Box<dyn Encode>>, f: &mut F) {
        for operation in operations.iter_mut() {
            if let Some(children) = operation.children_mut() {
                go(children, f);
            }
        }

        f(operations);
    }

    go(operations, &mut f);
}

/// Per-leaf deadzone mask computed against `effect` via a backward walk over the leaves.
pub fn deadzones(
    operations: &mut [Box<dyn Encode>],
    effect: impl Fn(&Effect) -> bool,
) -> Vec<bool> {
    let mut events = Vec::new();
    scan(operations, &mut events, &effect);

    let first = events.iter().position(|(_, writes)| *writes);

    let mut deadzones = vec![false; events.len()];

    let mut live = true;

    for (i, (reads, writes)) in events.iter().enumerate().rev() {
        if *writes {
            live = Some(i) == first;
        }
        if !live {
            deadzones[i] = true;
        }
        if *reads {
            live = true;
        }
    }

    deadzones
}

/// Records top-level leaf's read/write flags for `effect`.
fn scan(
    operations: &mut [Box<dyn Encode>],
    events: &mut Vec<(bool, bool)>,
    effect: &impl Fn(&Effect) -> bool,
) {
    for operations in operations.iter_mut() {
        let reads = operations.reads().iter().any(effect);
        let writes = operations.writes().iter().any(effect);
        events.push((reads, writes));
    }
}

/// Whether `register` is written before it is read in the slice.
fn overwritten(operations: &[Box<dyn Encode>], register: VMRegister) -> bool {
    for operation in operations {
        // Check if conditional since writes inside are not guaranteed
        if operation.is_branch() {
            if operation
                .reads()
                .iter()
                .any(|effect| matches!(effect, Effect::Register(r) if *r == register))
            {
                return false;
            }
            continue;
        }

        if operation
            .writes()
            .iter()
            .any(|effect| matches!(effect, Effect::Register(r) if *r == register))
        {
            return true;
        }

        if operation
            .reads()
            .iter()
            .any(|effect| matches!(effect, Effect::Register(r) if *r == register))
        {
            return false;
        }
    }
    false
}

/// Whether the given atom contains a branch.
fn branches(atom: &Vec<Box<dyn Encode>>) -> bool {
    atom.iter().any(|op| op.is_branch())
}

/// Extracts register read and write sets for an atom.
fn effects(atom: &Vec<Box<dyn Encode>>) -> (HashSet<VMRegister>, HashSet<VMRegister>) {
    let mut reads = HashSet::new();
    let mut writes = HashSet::new();

    for op in atom {
        for effect in op.reads() {
            if let Effect::Register(r) = effect {
                if r != VMRegister::None {
                    reads.insert(r);
                }
            }
        }

        for effect in op.writes() {
            if let Effect::Register(r) = effect {
                if r != VMRegister::None {
                    writes.insert(r);
                }
            }
        }
    }

    (reads, writes)
}

/// Finds [`VMRegister`]s in future atoms available to store intermediate state without conflicts.
pub fn vacant(
    atoms: &[Vec<Box<dyn Encode>>],
    pair: usize,
    count: usize,
    live: &HashSet<VMRegister>,
) -> Option<Vec<VMRegister>> {
    let (taken, _) = effects(&atoms[pair]);
    let mut result = Vec::with_capacity(count);
    let mut scanned = HashSet::new();

    for j in (pair + 1)..atoms.len() {
        let (reads, _) = effects(&atoms[j]);

        for operation in &atoms[j] {
            let Some(store) = operation.as_any().downcast_ref::<StoreRegister>() else {
                continue;
            };

            let register = store.destination;

            let full = matches!(store.width, VMWidth::Lower64 | VMWidth::Lower32);

            if full
                && !taken.contains(&register)
                && !reads.contains(&register)
                && !scanned.contains(&register)
                && !result.contains(&register)
                && live.contains(&register)
            {
                result.push(register);

                if result.len() == count {
                    return Some(result);
                }
            }
        }

        scanned.extend(reads);
    }

    None
}
