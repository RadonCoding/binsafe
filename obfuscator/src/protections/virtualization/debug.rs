#![allow(unused)]

use std::i32;

use crate::engine::Engine;
use crate::protections::virtualization::attestation::*;
use crate::protections::virtualization::language::{
    call, compute_memory, load_register, release, reserve, store_register,
};
use runtime::runtime::FnDef;
use runtime::vm::bytecode::{VMMemory, VMRegister, VMSegment, VMWidth};
use runtime::vm::encoders::load_address::LoadAddress;
use runtime::vm::encoders::load_immediate::LoadImmediate;
use runtime::vm::encoders::load_register::LoadRegister;
use runtime::vm::encoders::pop::Pop;
use runtime::vm::encoders::push::Push;
use runtime::vm::encoders::store_memory::StoreMemory;
use runtime::vm::encoders::store_register::StoreRegister;
use runtime::vm::encoders::Encode;

pub fn print(
    engine: &mut Engine,
    message: &str,
    register: Option<VMRegister>,
) -> Vec<Box<dyn Encode>> {
    const VOLATILE: &[VMRegister] = &[
        VMRegister::Rax,
        VMRegister::Rcx,
        VMRegister::Rdx,
        VMRegister::R8,
        VMRegister::R9,
        VMRegister::R10,
        VMRegister::R11,
    ];

    let mut instructions = Vec::<Box<dyn Encode>>::new();

    for &register in VOLATILE {
        instructions.extend(load_register(register));
    }

    if let Some(register) = register {
        instructions.extend(load_register(register));
    }

    let length = (message.len() + if register.is_some() { 19 } else { 2 } + 15) & !15;

    instructions.extend(reserve(length as u64));

    instructions.extend(write_string(VMRegister::Rsp, 0, message));

    let mut offset = message.len();

    if register.is_some() {
        instructions.extend(write_byte(VMRegister::Rsp, offset as i32, b' '));

        offset += 1;

        instructions.extend(compute_memory(
            VMRegister::Rsp,
            VMRegister::None,
            1,
            offset as i32,
            VMSegment::None,
        ));
        instructions.extend(store_register(VMRegister::Rcx));
        instructions.extend(store_register(VMRegister::Rdx));
        instructions.extend(call(engine, FnDef::Format));

        offset += 16;

        instructions.extend(write_byte(VMRegister::Rsp, offset as i32, b'\n'));
        instructions.extend(write_byte(VMRegister::Rsp, (offset + 1) as i32, 0));
    } else {
        instructions.extend(write_byte(VMRegister::Rsp, offset as i32, b'\n'));
        instructions.extend(write_byte(VMRegister::Rsp, (offset + 1) as i32, 0));
    }

    instructions.extend(compute_memory(
        VMRegister::Rsp,
        VMRegister::None,
        1,
        0,
        VMSegment::None,
    ));
    instructions.extend(store_register(VMRegister::Rcx));
    instructions.extend(call(engine, FnDef::Print));

    instructions.extend(release(length as u64));

    for &register in VOLATILE.iter().rev() {
        instructions.extend(store_register(register));
    }

    instructions
}

fn write_byte(base: VMRegister, displacement: i32, byte: u8) -> Vec<Box<dyn Encode>> {
    vec![
        Box::new(LoadImmediate {
            width: VMWidth::Lower8,
            source: vec![byte],
            keys: Default::default(),
        }),
        Box::new(LoadAddress {
            source: VMMemory {
                base,
                index: VMRegister::None,
                scale: 1,
                displacement,
                segment: VMSegment::None,
            },
            keys: Default::default(),
        }),
        Box::new(StoreMemory {
            width: VMWidth::Lower8,
            keys: Default::default(),
        }),
    ]
}

fn write_bytes(base: VMRegister, displacement: i32, bytes: &[u8]) -> Vec<Box<dyn Encode>> {
    let mut instructions = Vec::new();

    for (i, &b) in bytes.iter().enumerate() {
        instructions.extend(write_byte(base, displacement + i as i32, b));
    }
    instructions
}

fn write_string(base: VMRegister, displacement: i32, string: &str) -> Vec<Box<dyn Encode>> {
    write_bytes(base, displacement, string.as_bytes())
}
