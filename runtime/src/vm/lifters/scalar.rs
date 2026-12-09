use crate::vm::bytecode::{VMMemory, VMVector, VMWidth};
use crate::vm::encoders::store_extend::StoreExtend;
use crate::vm::encoders::{
    load_address::LoadAddress, load_memory::LoadMemory, load_vector::LoadVector,
    store_memory::StoreMemory, store_merge::StoreMerge, Encode,
};
use iced_x86::{Instruction, Mnemonic, OpKind};

pub(crate) fn encode(instruction: &Instruction) -> Option<Vec<Box<dyn Encode>>> {
    let mut operations = Vec::<Box<dyn Encode>>::new();

    let width = match instruction.mnemonic() {
        Mnemonic::Movss => VMWidth::Lower32,
        Mnemonic::Movsd => VMWidth::Lower64,
        _ => panic!("unsupported mnemonic: {:?}", instruction.mnemonic()),
    };

    match (instruction.op1_kind(), instruction.op0_kind()) {
        (OpKind::Register, OpKind::Register) => {
            let source = VMVector::from(instruction.op1_register());
            operations.push(Box::new(LoadVector {
                width,
                source,
                keys: Default::default(),
            }));
            let destination = VMVector::from(instruction.op0_register());
            operations.push(Box::new(StoreMerge {
                width,
                destination,
                keys: Default::default(),
            }));
        }
        (OpKind::Memory, OpKind::Register) => {
            let destination = VMVector::from(instruction.op0_register());
            operations.push(Box::new(LoadAddress {
                source: VMMemory::from(instruction),
                keys: Default::default(),
            }));
            operations.push(Box::new(LoadMemory {
                keys: Default::default(),
                width,
            }));
            operations.push(Box::new(StoreExtend {
                width,
                destination,
                keys: Default::default(),
            }));
        }
        (OpKind::Register, OpKind::Memory) => {
            let source = VMVector::from(instruction.op1_register());
            operations.push(Box::new(LoadVector {
                width,
                source,
                keys: Default::default(),
            }));
            operations.push(Box::new(LoadAddress {
                source: VMMemory::from(instruction),
                keys: Default::default(),
            }));
            operations.push(Box::new(StoreMemory {
                keys: Default::default(),
                width,
            }));
        }
        _ => unreachable!(),
    }

    Some(operations)
}
