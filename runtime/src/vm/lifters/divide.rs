use iced_x86::{Instruction, Mnemonic};

use crate::vm::bytecode::{VMRegister, VMWidth};
use crate::vm::encoders::{
    div::Div, load_register::LoadRegister, store_register::StoreRegister, Encode,
};
use crate::vm::lifters::{operation_width, source};

pub fn encode(instruction: &Instruction) -> Option<Vec<Box<dyn Encode>>> {
    match instruction.mnemonic() {
        Mnemonic::Div => wide(instruction, |width| Div {
            keys: Default::default(),
            width,
        }),
        Mnemonic::Idiv => wide(instruction, |width| Div {
            width: width.signed(),
            keys: Default::default(),
        }),
        mnemonic => panic!("unsupported mnemonic: {mnemonic:?}"),
    }
}

pub fn wide<O: Encode + 'static>(
    instruction: &Instruction,
    make: impl Fn(VMWidth) -> O,
) -> Option<Vec<Box<dyn Encode>>> {
    let width = operation_width(instruction, 0);

    let mut operations = Vec::<Box<dyn Encode>>::new();

    source(&mut operations, instruction, 0, width)?;

    match width {
        VMWidth::Lower8 | VMWidth::Higher8 => {
            operations.push(Box::new(LoadRegister {
                width: VMWidth::Lower8,
                source: VMRegister::Rax,
                keys: Default::default(),
            }));
            operations.push(Box::new(LoadRegister {
                width: VMWidth::Higher8,
                source: VMRegister::Rax,
                keys: Default::default(),
            }));
        }
        _ => {
            operations.push(Box::new(LoadRegister {
                width,
                source: VMRegister::Rax,
                keys: Default::default(),
            }));
            operations.push(Box::new(LoadRegister {
                width,
                source: VMRegister::Rdx,
                keys: Default::default(),
            }));
        }
    }

    operations.push(Box::new(make(width)));

    match width {
        VMWidth::Lower8 | VMWidth::Higher8 => {
            operations.push(Box::new(StoreRegister {
                width: VMWidth::Lower8,
                destination: VMRegister::Rax,
                keys: Default::default(),
            }));
            operations.push(Box::new(StoreRegister {
                width: VMWidth::Higher8,
                destination: VMRegister::Rax,
                keys: Default::default(),
            }));
        }
        _ => {
            operations.push(Box::new(StoreRegister {
                width,
                destination: VMRegister::Rax,
                keys: Default::default(),
            }));
            operations.push(Box::new(StoreRegister {
                width,
                destination: VMRegister::Rdx,
                keys: Default::default(),
            }));
        }
    }

    Some(operations)
}
