use iced_x86::{Instruction, OpKind};

use crate::vm::bytecode::{VMMemory, VMVector, VMWidth};
use crate::vm::encoders::{
    load_address::LoadAddress, load_memory::LoadMemory, load_vector::LoadVector,
    packed_byte_equal::PackedByteEqual, store_merge::StoreMerge, Encode,
};

pub fn encode(instruction: &Instruction) -> Option<Vec<Box<dyn Encode>>> {
    let mut operations = Vec::<Box<dyn Encode>>::new();

    let destination_vector = VMVector::from(instruction.op0_register());

    match instruction.op1_kind() {
        OpKind::Register => {
            let source_register = VMVector::from(instruction.op1_register());
            operations.push(Box::new(LoadVector {
                width: VMWidth::Lower128,
                source: source_register,
                keys: Default::default(),
            }));
        }
        OpKind::Memory => {
            operations.push(Box::new(LoadAddress {
                source: VMMemory::from(instruction),
                keys: Default::default(),
            }));
            operations.push(Box::new(LoadMemory {
                width: VMWidth::Lower128,
                keys: Default::default(),
            }));
        }
        _ => unreachable!(),
    }

    operations.push(Box::new(LoadVector {
        width: VMWidth::Lower128,
        source: destination_vector,
        keys: Default::default(),
    }));

    operations.push(Box::new(PackedByteEqual {
        width: VMWidth::Lower128,
        keys: Default::default(),
    }));

    operations.push(Box::new(StoreMerge {
        width: VMWidth::Lower128,
        destination: destination_vector,
        keys: Default::default(),
    }));

    Some(operations)
}
