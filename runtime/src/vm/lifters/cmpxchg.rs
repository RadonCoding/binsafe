use iced_x86::{Instruction, OpKind};

use crate::vm::bytecode::{Flag, VMCondition, VMLogic, VMMemory, VMRegister};
use crate::vm::encoders::block::Block;
use crate::vm::encoders::{
    compare_exchange::CompareExchange, discard::Discard, load_address::LoadAddress,
    load_register::LoadRegister, store_register::StoreRegister, sub::Sub, Encode,
};
use crate::vm::lifters::operation_width;

pub fn encode(
    mapper: &mut crate::mapper::Mapper,
    instruction: &Instruction,
) -> Option<Vec<Box<dyn Encode>>> {
    let destination_width = operation_width(instruction, 0);
    let source_register = VMRegister::from(instruction.op1_register());

    let mut operations = Vec::<Box<dyn Encode>>::new();

    match instruction.op0_kind() {
        OpKind::Memory => {
            operations.push(Box::new(LoadRegister {
                width: destination_width,
                source: VMRegister::Rax,
                keys: Default::default(),
            }));
            operations.push(Box::new(LoadRegister {
                width: destination_width,
                source: source_register,
                keys: Default::default(),
            }));
            operations.push(Box::new(LoadAddress {
                source: VMMemory::from(instruction),
                keys: Default::default(),
            }));
            operations.push(Box::new(CompareExchange {
                width: destination_width,
                keys: Default::default(),
            }));
            operations.push(Box::new(StoreRegister {
                width: destination_width,
                destination: VMRegister::Rax,
                keys: Default::default(),
            }));
        }
        OpKind::Register => {
            let destination_register = VMRegister::from(instruction.op0_register());

            operations.push(Box::new(LoadRegister {
                width: destination_width,
                source: VMRegister::Rax,
                keys: Default::default(),
            }));
            operations.push(Box::new(LoadRegister {
                width: destination_width,
                source: destination_register,
                keys: Default::default(),
            }));
            operations.push(Box::new(Sub {
                width: destination_width,
                keys: Default::default(),
            }));
            operations.push(Box::new(Discard::new()));

            operations.push(Box::new(LoadRegister {
                width: destination_width,
                source: destination_register,
                keys: Default::default(),
            }));
            operations.push(Box::new(StoreRegister {
                width: destination_width,
                destination: VMRegister::Rax,
                keys: Default::default(),
            }));

            let body = vec![
                Box::new(LoadRegister {
                    width: destination_width,
                    source: source_register,
                    keys: Default::default(),
                }) as Box<dyn Encode>,
                Box::new(StoreRegister {
                    width: destination_width,
                    destination: destination_register,
                    keys: Default::default(),
                }),
            ];
            operations.push(Box::new(Block::skip(
                VMLogic::SAND,
                vec![VMCondition::cmp(mapper, Flag::Zero, 0)],
                body,
            )));
        }
        _ => unreachable!(),
    }

    Some(operations)
}
