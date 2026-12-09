use std::cell::RefCell;
use std::matches;
use std::rc::Rc;

use rand::Rng;

use crate::runtime::Runtime;
use crate::utils::inverse;
use crate::vm::bytecode::{VMCode, VMRegister, VMWidth};
use crate::vm::encoders::branch::Branch;
use crate::vm::encoders::compound::Compound;
use crate::vm::encoders::discard::Discard;
use crate::vm::encoders::load_address::LoadAddress;
use crate::vm::encoders::load_immediate::LoadImmediate;
use crate::vm::encoders::load_vector_immediate::LoadVectorImmediate;
use crate::vm::encoders::load_register::LoadRegister;
use crate::vm::encoders::mul::Mul;
use crate::vm::encoders::rol::Rol;
use crate::vm::encoders::ror::Ror;
use crate::vm::encoders::store_register::StoreRegister;
use crate::vm::encoders::xor::Xor;
use crate::vm::encoders::{Effect, Encode};
use crate::vm::transform::{deadzones, Phase, Transform};

/// A planned seal for one operation, recording the keystream it will be sealed against.
pub enum Node {
    Leaf {
        index: usize,
        addend: u64,
        multiplier: u64,
        branch: bool,
    },
    Block {
        index: usize,
        trace: Vec<(u64, u64)>,
        children: Vec<Node>,
    },
}

/// The keystream schedule [`ImmediatePre`] records for [`Mutation`] and [`ImmediatePost`].
#[derive(Default)]
pub(crate) struct Schedule {
    pub nodes: Vec<Node>,
}

/// Splices the rolling immediates and records the keystream at each position.
pub(crate) struct ImmediatePre {
    pub offset: u64,
    pub attestation: bool,
    pub schedule: Rc<RefCell<Schedule>>,
}

/// Seals every immediate against the keystream planned by [`ImmediatePre`].
pub(crate) struct ImmediatePost {
    pub schedule: Rc<RefCell<Schedule>>,
}

impl Transform for ImmediatePre {
    fn phase(&self) -> Phase {
        Phase::Immediate
    }

    fn run(
        &self,
        rt: &mut Runtime,
        operations: Vec<Box<dyn Encode>>,
        rng: &mut dyn rand::RngCore,
    ) -> Vec<Box<dyn Encode>> {
        let mut operations = operations;

        let addend = rng.gen::<u64>();
        let multiplier = rng.gen::<u64>() | 1;

        let initializer = if self.attestation {
            let lcg = self
                .offset
                .wrapping_mul(rt.keys.multiplier)
                .wrapping_add(rt.keys.addend);
            ((lcg as u128 * rt.keys.secret as u128) >> 64) as u64
        } else {
            self.offset
        };

        let mut current_addend = addend;
        let mut current_multiplier = multiplier;

        let (mut nodes, _) = plan(
            rt,
            &mut operations,
            &mut current_addend,
            &mut current_multiplier,
            &mut *rng,
        );

        let sequence = vec![fuse(
            rt,
            restore(addend, multiplier, initializer, inverse(initializer | 1)),
        )];

        let shift = sequence.len();

        operations.splice(0..0, sequence);

        for node in &mut nodes {
            match node {
                Node::Leaf { index, .. } | Node::Block { index, .. } => *index += shift,
            }
        }

        self.schedule.borrow_mut().nodes = nodes;

        operations
    }
}

impl Transform for ImmediatePost {
    fn phase(&self) -> Phase {
        Phase::Immediate
    }

    fn run(
        &self,
        rt: &mut Runtime,
        operations: Vec<Box<dyn Encode>>,
        _rng: &mut dyn rand::RngCore,
    ) -> Vec<Box<dyn Encode>> {
        let mut operations = operations;

        let schedule = self.schedule.borrow();

        execute(rt, &mut operations, &schedule.nodes);

        operations
    }
}

/// Emits a sequence to restore [`VMRegister::VImmAdd`]/[`VMRegister::VImmMul`] using the current values.
fn restore(
    destination_addend: u64,
    destination_multiplier: u64,
    source_addend: u64,
    source_multiplier: u64,
) -> Vec<Box<dyn Encode>> {
    let mut sequence = Vec::<Box<dyn Encode>>::new();

    let mut source = destination_addend.to_le_bytes().to_vec();
    encrypt(&mut source, source_addend, source_multiplier);
    sequence.push(Box::new(LoadImmediate {
        width: VMWidth::Lower64,
        source,
        keys: Default::default(),
    }));

    let mut source = inverse(destination_multiplier).to_le_bytes().to_vec();
    encrypt(&mut source, source_addend, source_multiplier);
    sequence.push(Box::new(LoadImmediate {
        width: VMWidth::Lower64,
        source,
        keys: Default::default(),
    }));

    sequence.push(Box::new(StoreRegister {
        width: VMWidth::Lower64,
        destination: VMRegister::VImmMul,
        keys: Default::default(),
    }));

    sequence.push(Box::new(StoreRegister {
        width: VMWidth::Lower64,
        destination: VMRegister::VImmAdd,
        keys: Default::default(),
    }));

    sequence
}

/// Fuses a self-encrypting roll sequence into a single compound so it dispatches once.
fn fuse(rt: &mut Runtime, members: Vec<Box<dyn Encode>>) -> Box<dyn Encode> {
    let operations = members
        .iter()
        .map(|operation| operation.code().unwrap())
        .collect::<Vec<VMCode>>();

    let index = rt.compound(operations);

    Box::new(Compound { index, members })
}

/// Plans the keystream, splicing a roll compound after every top-level immediate.
fn plan(
    rt: &mut Runtime,
    operations: &mut Vec<Box<dyn Encode>>,
    addend: &mut u64,
    multiplier: &mut u64,
    rng: &mut dyn rand::RngCore,
) -> (Vec<Node>, Vec<(u64, u64)>) {
    let outer_addend = *addend;
    let outer_multiplier = *multiplier;

    let flags = deadzones(operations, |effect| {
        matches!(effect, Effect::Register(VMRegister::Flags))
    });

    let mut trace = Vec::with_capacity(operations.len());

    let mut nodes = Vec::new();

    let mut i = 0;

    let mut position = 0;

    let mut skip = 1;

    while i < operations.len() {
        trace.push((*addend, *multiplier));

        if let Some(children) = operations[i].children_mut() {
            let mut inner_addend = *addend;
            let mut inner_multiplier = *multiplier;

            let (child_nodes, mut inner_trace) =
                plan(rt, children, &mut inner_addend, &mut inner_multiplier, rng);

            if inner_addend != *addend || inner_multiplier != *multiplier {
                let sequence = vec![fuse(
                    rt,
                    restore(*addend, *multiplier, inner_addend, inner_multiplier),
                )];
                let length = sequence.len();
                children.extend(sequence);

                for _ in 0..length {
                    inner_trace.push((*addend, *multiplier));
                }
            }

            nodes.push(Node::Block {
                index: i,
                trace: inner_trace,
                children: child_nodes,
            });

            i += 1;

            position += 1;

            continue;
        }

        if operations[i].is_destination() || operations[i].is_branch() {
            if *addend != outer_addend || *multiplier != outer_multiplier {
                let sequence = vec![fuse(
                    rt,
                    restore(outer_addend, outer_multiplier, *addend, *multiplier),
                )];
                let length = sequence.len();
                operations.splice(i..i, sequence);

                *addend = outer_addend;
                *multiplier = outer_multiplier;

                for j in 0..length {
                    trace.insert(i + j, (*addend, *multiplier));
                }

                i += length;
            }
        }

        let branch = operations[i].is_branch();

        nodes.push(Node::Leaf {
            index: i,
            addend: *addend,
            multiplier: *multiplier,
            branch,
        });

        if rolls(&operations[i]) {
            skip -= 1;

            if !branch {
                if skip <= 0 {
                    let sequence = vec![fuse(
                        rt,
                        transform(addend, multiplier, !flags[position], rng),
                    )];
                    let length = sequence.len();
                    operations.splice(i + 1..i + 1, sequence);

                    for _ in 0..length {
                        trace.push((*addend, *multiplier));
                    }

                    i += length;

                    skip = rng.gen_range(1..=2);
                }
            }
        }

        i += 1;

        position += 1;
    }

    (nodes, trace)
}

/// Executes each planned operation against the keystream recorded for it.
fn execute(rt: &mut Runtime, operations: &mut [Box<dyn Encode>], nodes: &[Node]) {
    for node in nodes {
        match node {
            Node::Leaf {
                index,
                addend,
                multiplier,
                ..
            } => {
                operations[*index].seal(rt, &mut |source, _| encrypt(source, *addend, *multiplier));
            }
            Node::Block {
                index,
                trace,
                children,
            } => {
                if let Some(body) = operations[*index].children_mut() {
                    execute(rt, body, children);
                }

                operations[*index].seal(rt, &mut |source: &mut [u8], idx| {
                    let (addend, multiplier) = trace[idx];
                    encrypt(source, addend, multiplier);
                });
            }
        }
    }
}

/// Whether the operation rolls the keystream after it is sealed.
fn rolls(operation: &Box<dyn Encode>) -> bool {
    operation.as_any().downcast_ref::<LoadImmediate>().is_some()
        || operation
            .as_any()
            .downcast_ref::<LoadVectorImmediate>()
            .is_some()
        || operation.as_any().downcast_ref::<LoadAddress>().is_some()
        || operation.as_any().downcast_ref::<Branch>().is_some()
}

/// Encrypts `source` against `addend` and `multiplier`.
fn encrypt(source: &mut [u8], addend: u64, multiplier: u64) {
    for chunk in source.chunks_mut(8) {
        let mut buffer = [0u8; 8];
        buffer[..chunk.len()].copy_from_slice(chunk);

        let plaintext = u64::from_le_bytes(buffer);
        let ciphertext = plaintext.wrapping_add(addend).wrapping_mul(multiplier);
        chunk.copy_from_slice(&ciphertext.to_le_bytes()[..chunk.len()]);
    }
}

/// Seals an inserted [`Encode`]'s keys to identity against the keystream it will see.
fn seal(operation: &mut dyn Encode, addend: u64, multiplier: u64) {
    let count = (operation.consumes() + operation.produces()) as usize;

    if let Some(keys) = operation.keys() {
        keys.seal(count, &mut |source, _| encrypt(source, addend, multiplier));
    }
}

/// Creates a random transformation sequence for [`VMRegister::VImmAdd`] and [`VMRegister::VImmMul`] while preserving flags.
fn transform(
    addend: &mut u64,
    multiplier: &mut u64,
    preserve: bool,
    rng: &mut dyn rand::RngCore,
) -> Vec<Box<dyn Encode>> {
    let mut sequence = Vec::<Box<dyn Encode>>::new();

    if preserve {
        sequence.push(Box::new(LoadRegister {
            width: VMWidth::Lower64,
            source: VMRegister::Flags,
            keys: Default::default(),
        }));
        seal(sequence.last_mut().unwrap().as_mut(), *addend, *multiplier);
    }

    match rng.gen_range(0..2) {
        0 => {
            let (width, mut source, operation, apply): (
                VMWidth,
                Vec<u8>,
                Box<dyn Encode>,
                Box<dyn FnOnce(&mut u64)>,
            ) = match rng.gen_range(0..3) {
                0 => {
                    let (width, constant) = match rng.gen_range(0..10) {
                        0..=4 => (VMWidth::Lower8, rng.gen::<u8>() as u64),
                        5..=7 => (VMWidth::Lower16, rng.gen::<u16>() as u64),
                        8 => (VMWidth::Lower32, rng.gen::<u32>() as u64),
                        _ => (VMWidth::Lower64, rng.gen::<u64>()),
                    };

                    (
                        width,
                        constant.to_le_bytes()[..width.size()].to_vec(),
                        Box::new(Xor {
                            width: VMWidth::Lower64,
                            keys: Default::default(),
                        }),
                        Box::new(move |addend| *addend ^= constant),
                    )
                }
                1 => {
                    let count = rng.gen_range(1..64u32);

                    (
                        VMWidth::Lower8,
                        vec![count as u8],
                        Box::new(Rol {
                            width: VMWidth::Lower64,
                            keys: Default::default(),
                        }),
                        Box::new(move |addend| *addend = addend.rotate_left(count)),
                    )
                }
                _ => {
                    let count = rng.gen_range(1..64u32);

                    (
                        VMWidth::Lower8,
                        vec![count as u8],
                        Box::new(Ror {
                            width: VMWidth::Lower64,
                            keys: Default::default(),
                        }),
                        Box::new(move |addend| *addend = addend.rotate_right(count)),
                    )
                }
            };

            encrypt(&mut source, *addend, *multiplier);

            sequence.push(Box::new(LoadRegister {
                width: VMWidth::Lower64,
                source: VMRegister::VImmAdd,
                keys: Default::default(),
            }));

            sequence.push(Box::new(LoadImmediate {
                width,
                source,
                keys: Default::default(),
            }));

            sequence.push(operation);

            sequence.push(Box::new(StoreRegister {
                width: VMWidth::Lower64,
                destination: VMRegister::VImmAdd,
                keys: Default::default(),
            }));

            apply(addend);
        }
        _ => {
            let (width, factor, mut source): (VMWidth, u64, Vec<u8>) = match rng.gen_range(0..10) {
                0..=4 => {
                    let v = rng.gen::<u8>() | 1;
                    (VMWidth::Lower8, v as u64, v.to_le_bytes().to_vec())
                }
                5..=7 => {
                    let v = rng.gen::<u16>() | 1;
                    (VMWidth::Lower16, v as u64, v.to_le_bytes().to_vec())
                }
                8 => {
                    let v = rng.gen::<u32>() | 1;
                    (VMWidth::Lower32, v as u64, v.to_le_bytes().to_vec())
                }
                _ => {
                    let v = rng.gen::<u64>() | 1;
                    (VMWidth::Lower64, v, v.to_le_bytes().to_vec())
                }
            };

            let inverse = inverse(factor);

            encrypt(&mut source, *addend, *multiplier);

            sequence.push(Box::new(LoadRegister {
                width: VMWidth::Lower64,
                source: VMRegister::VImmMul,
                keys: Default::default(),
            }));

            sequence.push(Box::new(LoadImmediate {
                width,
                source,
                keys: Default::default(),
            }));
            sequence.push(Box::new(Mul {
                width: VMWidth::Lower64,
                keys: Default::default(),
            }));

            sequence.push(Box::new(StoreRegister {
                width: VMWidth::Lower64,
                destination: VMRegister::VImmMul,
                keys: Default::default(),
            }));

            sequence.push(Box::new(Discard::new()));

            *multiplier = multiplier.wrapping_mul(inverse);
        }
    }

    if preserve {
        sequence.push(Box::new(StoreRegister {
            width: VMWidth::Lower64,
            destination: VMRegister::Flags,
            keys: Default::default(),
        }));
        seal(sequence.last_mut().unwrap().as_mut(), *addend, *multiplier);
    }

    sequence
}
