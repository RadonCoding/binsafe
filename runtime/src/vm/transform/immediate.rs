use std::matches;

use rand::Rng;

use crate::runtime::Runtime;
use crate::utils::inverse;
use crate::vm::bytecode::{VMRegister, VMWidth};
use crate::vm::encoders::branch::Branch;
use crate::vm::encoders::discard::Discard;
use crate::vm::encoders::load_address::LoadAddress;
use crate::vm::encoders::load_immediate::LoadImmediate;
use crate::vm::encoders::load_register::LoadRegister;
use crate::vm::encoders::mul::Mul;
use crate::vm::encoders::rol::Rol;
use crate::vm::encoders::ror::Ror;
use crate::vm::encoders::store_register::StoreRegister;
use crate::vm::encoders::xor::Xor;
use crate::vm::encoders::{Effect, Encode};
use crate::vm::transform::{deadzones, Phase, Transform};

struct Encryptor<'a> {
    rt: &'a mut Runtime,
    operations: &'a mut Vec<Box<dyn Encode>>,
    addend: u64,
    multiplier: u64,
    rng: &'a mut dyn rand::RngCore,
}

/// Encrypts every immediate against rolling immediates held in [`VMReg::VImmAdd`] and [`VMReg::VImmMul`].
pub struct Immediate {
    pub offset: u64,
    pub attestation: bool,
}

impl Transform for Immediate {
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

        let mut encryptor = Encryptor::new(rt, &mut operations, addend, multiplier, rng);

        encryptor.process();

        operations.splice(
            0..0,
            restore(addend, multiplier, initializer, inverse(initializer | 1)),
        );

        operations
    }
}

impl<'a> Encryptor<'a> {
    /// Builds an [`Encryptor`] with a deadzone mask derived from a depth-first flag-effect scan over `operations` and their children.
    fn new(
        rt: &'a mut Runtime,
        operations: &'a mut Vec<Box<dyn Encode>>,
        addend: u64,
        multiplier: u64,
        rng: &'a mut dyn rand::RngCore,
    ) -> Self {
        Self {
            rt,
            operations,
            addend,
            multiplier,
            rng,
        }
    }

    /// Encrypts each operation in execution order, rolling both keys after every immediate.
    fn process(&mut self) {
        walk(
            self.rt,
            self.operations,
            &mut self.addend,
            &mut self.multiplier,
            &mut *self.rng,
        );
    }
}

/// Emits a sequence to restore [`VMReg::VImmAdd`]/[`VMReg::VImmMul`] using the current values.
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

/// Encrypts each leaf in place splicing a roll sequence after every top-level immediate.
fn walk(
    rt: &mut Runtime,
    operations: &mut Vec<Box<dyn Encode>>,
    addend: &mut u64,
    multiplier: &mut u64,
    rng: &mut dyn rand::RngCore,
) -> Vec<(u64, u64)> {
    let outer_addend = *addend;
    let outer_multiplier = *multiplier;

    let flags = deadzones(operations, |effect| {
        matches!(effect, Effect::Register(VMRegister::Flags))
    });

    let mut trace = Vec::with_capacity(operations.len());

    let mut i = 0;

    let mut position = 0;

    let mut skip = 1;

    while i < operations.len() {
        trace.push((*addend, *multiplier));

        if let Some(children) = operations[i].children_mut() {
            let mut inner_addend = *addend;
            let mut inner_multiplier = *multiplier;

            let mut inner_trace = walk(rt, children, &mut inner_addend, &mut inner_multiplier, rng);

            if inner_addend != *addend || inner_multiplier != *multiplier {
                let sequence = restore(*addend, *multiplier, inner_addend, inner_multiplier);
                let length = sequence.len();
                children.extend(sequence);

                for _ in 0..length {
                    inner_trace.push((*addend, *multiplier));
                }
            }

            operations[i].seal(rt, &mut |source: &mut [u8], index| {
                let (addend, multiplier) = inner_trace[index];
                encrypt(source, addend, multiplier);
            });

            i += 1;

            position += 1;

            continue;
        }

        if operations[i].is_destination() || operations[i].is_branch() {
            if *addend != outer_addend || *multiplier != outer_multiplier {
                let sequence = restore(outer_addend, outer_multiplier, *addend, *multiplier);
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

        if leaf(&mut operations[i], rt, *addend, *multiplier) {
            skip -= 1;

            if !operations[i].is_branch() {
                if skip <= 0 {
                    let sequence = transform(addend, multiplier, !flags[position], rng);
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

    trace
}

/// Seals the operation against the current keys, returning whether it rolls the keystream afterwards.
fn leaf(operation: &mut Box<dyn Encode>, rt: &mut Runtime, addend: u64, multiplier: u64) -> bool {
    operation.seal(rt, &mut |source, _| encrypt(source, addend, multiplier));

    operation.as_any().downcast_ref::<LoadImmediate>().is_some()
        || operation.as_any().downcast_ref::<LoadAddress>().is_some()
        || operation.as_any().downcast_ref::<Branch>().is_some()
}

/// Encrypts `source` against `addend` and `multiplier`.
pub fn encrypt(source: &mut [u8], addend: u64, multiplier: u64) {
    let mut buffer = [0u8; 8];
    buffer[..source.len()].copy_from_slice(source);

    let plaintext = u64::from_le_bytes(buffer);
    let ciphertext = plaintext.wrapping_add(addend).wrapping_mul(multiplier);
    source.copy_from_slice(&ciphertext.to_le_bytes()[..source.len()]);
}

/// Seals an inserted [`Encode`]'s keys to identity against the keystream it will see.
fn blind(operation: &mut dyn Encode, addend: u64, multiplier: u64) {
    let count = (operation.consumes() + operation.produces()) as usize;

    if let Some(keys) = operation.keys() {
        keys.seal(count, &mut |source, _| encrypt(source, addend, multiplier));
    }
}

/// Creates a random transformation sequence for [`VMReg::VImmAdd`] and [`VMReg::VImmMul`] while preserving flags.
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
        blind(sequence.last_mut().unwrap().as_mut(), *addend, *multiplier);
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
        blind(sequence.last_mut().unwrap().as_mut(), *addend, *multiplier);
    }

    sequence
}
