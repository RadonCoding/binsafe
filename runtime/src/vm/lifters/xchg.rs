use iced_x86::{Instruction, OpKind, Register};

use crate::vm::bytecode::{VMMemory, VMRegister, VMWidth};
use crate::vm::encoders::{
    exchange::Exchange, load_address::LoadAddress, load_register::LoadRegister,
    store_register::StoreRegister, Encode,
};
use crate::vm::lifters::operation_width;

pub(crate) fn encode(instruction: &Instruction) -> Option<Vec<Box<dyn Encode>>> {
    let mut operations = Vec::<Box<dyn Encode>>::new();

    match (instruction.op0_kind(), instruction.op1_kind()) {
        (OpKind::Register, OpKind::Register) => {
            let destination_width = operation_width(instruction, 0);
            let destination_register = VMRegister::from(instruction.op0_register());
            let source_width = operation_width(instruction, 1);
            let source_register = VMRegister::from(instruction.op1_register());

            operations.push(Box::new(LoadRegister {
                width: destination_width,
                source: destination_register,
                keys: Default::default(),
            }));
            operations.push(Box::new(LoadRegister {
                width: destination_width,
                source: source_register,
                keys: Default::default(),
            }));
            operations.push(Box::new(StoreRegister {
                width: destination_width,
                destination: destination_register,
                keys: Default::default(),
            }));
            operations.push(Box::new(StoreRegister {
                width: source_width,
                destination: source_register,
                keys: Default::default(),
            }));
        }
        (OpKind::Memory, OpKind::Register) => {
            exchange(&mut operations, instruction, instruction.op1_register())
        }
        (OpKind::Register, OpKind::Memory) => {
            exchange(&mut operations, instruction, instruction.op0_register())
        }
        _ => unreachable!(),
    }

    Some(operations)
}

fn exchange(operations: &mut Vec<Box<dyn Encode>>, instruction: &Instruction, register: Register) {
    let destination_width = VMWidth::from(register);
    let destination_register = VMRegister::from(register);

    operations.push(Box::new(LoadRegister {
        width: destination_width,
        source: destination_register,
        keys: Default::default(),
    }));
    operations.push(Box::new(LoadAddress {
        source: VMMemory::from(instruction),
        keys: Default::default(),
    }));
    operations.push(Box::new(Exchange {
        width: destination_width,
        keys: Default::default(),
    }));
    operations.push(Box::new(StoreRegister {
        width: destination_width,
        destination: destination_register,
        keys: Default::default(),
    }));
}
