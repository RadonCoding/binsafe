use crate::vm::bytecode::{VMRegister, VMWidth};
use crate::vm::encoders::{
    cpuid::Cpuid, load_register::LoadRegister, store_register::StoreRegister, Encode,
};
use iced_x86::Instruction;

pub fn encode(_instruction: &Instruction) -> Option<Vec<Box<dyn Encode>>> {
    Some(vec![
        Box::new(LoadRegister {
            width: VMWidth::Lower32,
            source: VMRegister::Rax,
        }),
        Box::new(LoadRegister {
            width: VMWidth::Lower32,
            source: VMRegister::Rcx,
        }),
        Box::new(Cpuid::new()),
        Box::new(StoreRegister {
            width: VMWidth::Lower32,
            destination: VMRegister::Rdx,
        }),
        Box::new(StoreRegister {
            width: VMWidth::Lower32,
            destination: VMRegister::Rcx,
        }),
        Box::new(StoreRegister {
            width: VMWidth::Lower32,
            destination: VMRegister::Rbx,
        }),
        Box::new(StoreRegister {
            width: VMWidth::Lower32,
            destination: VMRegister::Rax,
        }),
    ])
}
