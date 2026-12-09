use iced_x86::{Register, UsedRegister};
use runtime::{
    mapper::Mappable,
    utils,
    vm::bytecode::{VMRegister, VMVector},
};

use crate::State;

pub(super) const VIRTUAL_REGISTERS: [VMRegister; 17] = [
    VMRegister::Rax,
    VMRegister::Rcx,
    VMRegister::Rdx,
    VMRegister::Rbx,
    VMRegister::Rsp,
    VMRegister::Rbp,
    VMRegister::Rsi,
    VMRegister::Rdi,
    VMRegister::R8,
    VMRegister::R9,
    VMRegister::R10,
    VMRegister::R11,
    VMRegister::R12,
    VMRegister::R13,
    VMRegister::R14,
    VMRegister::R15,
    VMRegister::Flags,
];

pub(super) const VIRTUAL_VECTORS: [VMVector; 16] = [
    VMVector::Ymm0,
    VMVector::Ymm1,
    VMVector::Ymm2,
    VMVector::Ymm3,
    VMVector::Ymm4,
    VMVector::Ymm5,
    VMVector::Ymm6,
    VMVector::Ymm7,
    VMVector::Ymm8,
    VMVector::Ymm9,
    VMVector::Ymm10,
    VMVector::Ymm11,
    VMVector::Ymm12,
    VMVector::Ymm13,
    VMVector::Ymm14,
    VMVector::Ymm15,
];

const NATIVE_REGISTERS: &[Register] = &[
    Register::RAX,
    Register::RCX,
    Register::RDX,
    Register::RBX,
    Register::RBP,
    Register::RSI,
    Register::RDI,
    Register::R8,
    Register::R9,
    Register::R10,
    Register::R11,
    Register::R12,
    Register::R13,
    Register::R14,
    Register::R15,
];

pub(super) const IMMEDIATES: &[u64] = &[0, 0xFFFF_FFFF_FFFF_FFFF];

pub(super) fn baseline() -> State {
    let mut state = State::default();

    for register in [
        VMRegister::Rax,
        VMRegister::Rcx,
        VMRegister::Rdx,
        VMRegister::Rbx,
        VMRegister::Rbp,
        VMRegister::Rsi,
        VMRegister::Rdi,
        VMRegister::R8,
        VMRegister::R9,
        VMRegister::R10,
        VMRegister::R11,
        VMRegister::R12,
        VMRegister::R13,
        VMRegister::R14,
        VMRegister::R15,
        VMRegister::Flags,
    ] {
        state.registers.insert(register, 0);
    }

    for &vector in VMVector::VARIANTS {
        state.vectors.insert(vector, [0u128; 2]);
    }

    state
}

pub(super) fn vector(mut state: State, register: VMVector, bytes: [u128; 2]) -> State {
    state.vectors.insert(register, bytes);
    state
}

pub(crate) fn register(operand: usize, size: usize) -> Register {
    utils::register_of_size(NATIVE_REGISTERS[operand % NATIVE_REGISTERS.len()], size).unwrap()
}

pub(super) fn available(used: &[UsedRegister]) -> Register {
    NATIVE_REGISTERS
        .iter()
        .copied()
        .find(|candidate| !used.iter().any(|used| used.register() == *candidate))
        .unwrap()
}
