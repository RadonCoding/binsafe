use iced_x86::{Instruction, OpKind};

use crate::vm::bytecode::{VMMemory, VMVector, VMWidth};
use crate::vm::encoders::{
    load_address::LoadAddress, load_memory::LoadMemory, load_vector::LoadVector,
    packed_byte_equal::PackedByteEqual, Encode,
};
use crate::vm::lifters::store;

pub(crate) fn encode(instruction: &Instruction) -> Option<Vec<Box<dyn Encode>>> {
    let mut operations = Vec::<Box<dyn Encode>>::new();

    let destination = VMVector::from(instruction.op0_register());

    let width = if instruction.op0_register().is_ymm() {
        VMWidth::Lower256
    } else {
        VMWidth::Lower128
    };

    let (first, second) = if instruction.op_count() == 3 {
        (1, 2)
    } else {
        (0, 1)
    };

    for &index in &[first, second] {
        match instruction.op_kind(index) {
            OpKind::Register => {
                operations.push(Box::new(LoadVector {
                    width,
                    source: VMVector::from(instruction.op_register(index)),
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
    }

    operations.push(Box::new(PackedByteEqual {
        width,
        keys: Default::default(),
    }));

    store(&mut operations, instruction, destination, width);

    Some(operations)
}
