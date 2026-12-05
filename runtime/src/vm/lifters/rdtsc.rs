use crate::vm::bytecode::{VMRegister, VMWidth};
use crate::vm::encoders::{store_register::StoreRegister, timestamp::Timestamp, Encode};
use iced_x86::Instruction;

pub fn encode(_instruction: &Instruction) -> Option<Vec<Box<dyn Encode>>> {
    Some(vec![
        Box::new(Timestamp::new()),
        Box::new(StoreRegister {
            width: VMWidth::Lower32,
            destination: VMRegister::Rdx,
            keys: Default::default(),
        }),
        Box::new(StoreRegister {
            width: VMWidth::Lower32,
            destination: VMRegister::Rax,
            keys: Default::default(),
        }),
    ])
}
