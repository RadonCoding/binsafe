use iced_x86::{Instruction, OpKind};

use crate::vm::bytecode::{VMMemory, VMRegister, VMVector, VMWidth};
use crate::vm::encoders::insert::Insert;
use crate::vm::encoders::load_address::LoadAddress;
use crate::vm::encoders::load_memory::LoadMemory;
use crate::vm::encoders::load_register::LoadRegister;
use crate::vm::encoders::load_vector::LoadVector;
use crate::vm::encoders::Encode;
use crate::vm::lifters::store;

pub(crate) fn encode(instruction: &Instruction) -> Option<Vec<Box<dyn Encode>>> {
    let mut operations = Vec::<Box<dyn Encode>>::new();

    let destination = VMVector::from(instruction.op0_register());

    let (vector, word) = if instruction.op_count() == 4 {
        (1, 2)
    } else {
        (0, 1)
    };

    operations.push(Box::new(LoadVector {
        width: VMWidth::Lower128,
        source: VMVector::from(instruction.op_register(vector)),
        keys: Default::default(),
    }));

    match instruction.op_kind(word) {
        OpKind::Register => {
            operations.push(Box::new(LoadRegister {
                width: VMWidth::Lower16,
                source: VMRegister::from(instruction.op_register(word)),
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
                width: VMWidth::Lower16,
            }));
        }
        _ => unreachable!(),
    }

    operations.push(Box::new(Insert {
        width: VMWidth::Lower128,
        position: instruction.immediate8() & 7,
        keys: Default::default(),
    }));

    store(&mut operations, instruction, destination, VMWidth::Lower128);

    Some(operations)
}
