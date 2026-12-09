use iced_x86::{Instruction, Mnemonic, OpKind};

use crate::vm::bytecode::{VMMemory, VMVector, VMWidth};
use crate::vm::encoders::load_address::LoadAddress;
use crate::vm::encoders::load_memory::LoadMemory;
use crate::vm::encoders::load_vector::LoadVector;
use crate::vm::encoders::load_vector_immediate::LoadVectorImmediate;
use crate::vm::encoders::shuffle::Shuffle;
use crate::vm::encoders::Encode;
use crate::vm::lifters::store;

fn control(mnemonic: Mnemonic, imm: u8) -> [u8; 16] {
    let mut bytes = [0u8; 16];

    match mnemonic {
        Mnemonic::Pshufd | Mnemonic::Vpshufd => {
            for b in 0..16 {
                let selector = (imm >> (2 * (b / 4))) & 3;
                bytes[b] = selector * 4 + (b as u8 % 4);
            }
        }
        Mnemonic::Pshuflw | Mnemonic::Vpshuflw => {
            for b in 0..8 {
                let selector = (imm >> (2 * (b / 2))) & 3;
                bytes[b] = selector * 2 + (b as u8 % 2);
            }

            for b in 8..16 {
                bytes[b] = b as u8;
            }
        }
        Mnemonic::Pshufhw | Mnemonic::Vpshufhw => {
            for b in 0..8 {
                bytes[b] = b as u8;
            }

            for b in 8..16 {
                let local = b - 8;
                let selector = (imm >> (2 * (local / 2))) & 3;
                bytes[b] = 8 + selector * 2 + (local as u8 % 2);
            }
        }
        _ => unreachable!(),
    }

    bytes
}

pub(crate) fn encode(instruction: &Instruction) -> Option<Vec<Box<dyn Encode>>> {
    let mut operations = Vec::<Box<dyn Encode>>::new();

    let destination = VMVector::from(instruction.op0_register());

    let width = if instruction.op0_register().is_ymm() {
        VMWidth::Lower256
    } else {
        VMWidth::Lower128
    };

    match instruction.op_kind(1) {
        OpKind::Register => {
            operations.push(Box::new(LoadVector {
                width,
                source: VMVector::from(instruction.op_register(1)),
                keys: Default::default(),
            }));
        }
        OpKind::Memory => {
            operations.push(Box::new(LoadAddress {
                source: VMMemory::from(instruction),
                keys: Default::default(),
            }));
            operations.push(Box::new(LoadMemory {
                keys: Default::default(),
                width,
            }));
        }
        _ => unreachable!(),
    }

    let lane = control(instruction.mnemonic(), instruction.immediate8());

    let mut source = lane.to_vec();

    if width == VMWidth::Lower256 {
        source.extend_from_slice(&lane);
    }

    operations.push(Box::new(LoadVectorImmediate {
        width,
        source,
        keys: Default::default(),
    }));

    operations.push(Box::new(Shuffle {
        width,
        keys: Default::default(),
    }));

    store(&mut operations, instruction, destination, width);

    Some(operations)
}
