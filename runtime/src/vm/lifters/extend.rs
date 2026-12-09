use iced_x86::{Instruction, Mnemonic, OpKind};

use crate::vm::bytecode::{VMMemory, VMRegister};
use crate::vm::encoders::{
    load_address::LoadAddress, load_memory::LoadMemory, load_register::LoadRegister,
    store_register::StoreRegister, Encode,
};
use crate::vm::lifters::operation_width;

pub(crate) fn encode(instruction: &Instruction) -> Option<Vec<Box<dyn Encode>>> {
    let mut operations = Vec::<Box<dyn Encode>>::new();

    let signed = matches!(instruction.mnemonic(), Mnemonic::Movsx | Mnemonic::Movsxd);

    let destination_width = operation_width(instruction, 0);
    let destination_register = VMRegister::from(instruction.op0_register());

    let source_width = operation_width(instruction, 1);
    let source_width = if signed {
        source_width.signed()
    } else {
        source_width
    };

    match instruction.op1_kind() {
        OpKind::Register => {
            let source_register = VMRegister::from(instruction.op1_register());

            operations.push(Box::new(LoadRegister {
                width: source_width,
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
                width: source_width,
                keys: Default::default(),
            }));
        }

        _ => unreachable!(),
    }

    operations.push(Box::new(StoreRegister {
        width: destination_width,
        destination: destination_register,
        keys: Default::default(),
    }));

    Some(operations)
}
