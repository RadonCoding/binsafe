use iced_x86::{Code, Instruction};

use crate::vm::bytecode::{VMMemory, VMRegister, VMWidth};
use crate::vm::encoders::{load_address::LoadAddress, store_register::StoreRegister, Encode};

pub(crate) fn encode(instruction: &Instruction) -> Option<Vec<Box<dyn Encode>>> {
    let destination_width = match instruction.code() {
        Code::Lea_r64_m => VMWidth::Lower64,
        Code::Lea_r32_m => VMWidth::Lower32,
        Code::Lea_r16_m => VMWidth::Lower16,
        _ => panic!("unsupported code: {:?}", instruction.code()),
    };

    let destination_register = VMRegister::from(instruction.op0_register());

    Some(vec![
        Box::new(LoadAddress {
            source: VMMemory::from(instruction),
            keys: Default::default(),
        }),
        Box::new(StoreRegister {
            width: destination_width,
            destination: destination_register,
            keys: Default::default(),
        }),
    ])
}
