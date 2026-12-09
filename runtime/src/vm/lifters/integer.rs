use crate::vm::bytecode::{VMMemory, VMRegister, VMVector, VMWidth};
use crate::vm::encoders::store_extend::StoreExtend;
use crate::vm::encoders::store_memory::StoreMemory;
use crate::vm::encoders::{
    load_address::LoadAddress, load_memory::LoadMemory, load_register::LoadRegister,
    load_vector::LoadVector, store_register::StoreRegister, Encode,
};
use iced_x86::{Instruction, Mnemonic, OpKind};

pub(crate) fn encode(instruction: &Instruction) -> Option<Vec<Box<dyn Encode>>> {
    let mut operations = Vec::<Box<dyn Encode>>::new();

    let width = match instruction.mnemonic() {
        Mnemonic::Movd => VMWidth::Lower32,
        Mnemonic::Movq => VMWidth::Lower64,
        _ => panic!("unsupported mnemonic: {:?}", instruction.mnemonic()),
    };

    match instruction.op1_kind() {
        OpKind::Register => {
            if instruction.op1_register().is_vector_register() {
                let source = VMVector::from(instruction.op1_register());
                operations.push(Box::new(LoadVector {
                    width,
                    source,
                    keys: Default::default(),
                }));
            } else {
                let source_register = VMRegister::from(instruction.op1_register());
                operations.push(Box::new(LoadRegister {
                    width,
                    source: source_register,
                    keys: Default::default(),
                }));
            }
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

    match instruction.op0_kind() {
        OpKind::Register => {
            if instruction.op0_register().is_vector_register() {
                let destination = VMVector::from(instruction.op0_register());
                operations.push(Box::new(StoreExtend {
                    width,
                    destination,
                    keys: Default::default(),
                }));
            } else {
                let destination = VMRegister::from(instruction.op0_register());
                operations.push(Box::new(StoreRegister {
                    width,
                    destination,
                    keys: Default::default(),
                }));
            }
        }
        OpKind::Memory => {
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
