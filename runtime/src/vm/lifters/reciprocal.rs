use crate::vm::bytecode::{VMMemory, VMVector, VMWidth};
use crate::vm::encoders::{
    load_address::LoadAddress, load_memory::LoadMemory, load_vector::LoadVector,
    reciprocal::Reciprocal, store_merge::StoreMerge, Encode,
};
use iced_x86::{Instruction, OpKind};

pub(crate) fn encode(instruction: &Instruction) -> Option<Vec<Box<dyn Encode>>> {
    let mut operations = Vec::<Box<dyn Encode>>::new();

    let width = VMWidth::Lower32;
    let destination = VMVector::from(instruction.op0_register());

    match instruction.op1_kind() {
        OpKind::Register => {
            let source = VMVector::from(instruction.op1_register());
            operations.push(Box::new(LoadVector {
                width,
                source,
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

    operations.push(Box::new(Reciprocal::new()));
    operations.push(Box::new(StoreMerge {
        width,
        destination,
        keys: Default::default(),
    }));

    Some(operations)
}
