pub mod bytecode;
pub mod encoders;
pub mod functions;
pub mod handlers;
pub mod lifters;
mod snapshot;
pub mod transform;
pub mod utils;

use crate::vm::bytecode::{VMRegister, VMVector};
use iced_x86::code_asm::{
    r10, r11, r13, r14, r15, r8, r9, rax, rbp, rbx, rcx, rdi, rdx, rsi, xmm0, xmm1, xmm10, xmm11,
    xmm12, xmm13, xmm14, xmm15, xmm2, xmm3, xmm4, xmm5, xmm6, xmm7, xmm8, xmm9, ymm0, ymm1, ymm10,
    ymm11, ymm12, ymm13, ymm14, ymm15, ymm2, ymm3, ymm4, ymm5, ymm6, ymm7, ymm8, ymm9,
    AsmRegister64, AsmRegisterXmm, AsmRegisterYmm,
};

const REGISTERS_TO_NATIVE_VOLATILE: &[(VMRegister, AsmRegister64)] = &[
    (VMRegister::Rax, rax),
    (VMRegister::Rcx, rcx),
    (VMRegister::Rdx, rdx),
    (VMRegister::R8, r8),
    (VMRegister::R9, r9),
    (VMRegister::R10, r10),
    (VMRegister::R11, r11),
];

const REGISTERS_TO_NATIVE_NONVOLATILE: &[(VMRegister, AsmRegister64)] = &[
    (VMRegister::Rbx, rbx),
    (VMRegister::Rbp, rbp),
    (VMRegister::Rsi, rsi),
    (VMRegister::Rdi, rdi),
    (VMRegister::R13, r13),
    (VMRegister::R14, r14),
    (VMRegister::R15, r15),
];

const REGISTERS_TO_NATIVE_LENGTH: usize =
    REGISTERS_TO_NATIVE_VOLATILE.len() + REGISTERS_TO_NATIVE_NONVOLATILE.len();

const REGISTERS_TO_NATIVE: [(VMRegister, AsmRegister64); REGISTERS_TO_NATIVE_LENGTH] = {
    let mut out = [(VMRegister::None, rax); REGISTERS_TO_NATIVE_LENGTH];

    let mut i = 0;

    while i < REGISTERS_TO_NATIVE_VOLATILE.len() {
        out[i] = REGISTERS_TO_NATIVE_VOLATILE[i];
        i += 1;
    }
    while i < REGISTERS_TO_NATIVE_LENGTH {
        out[i] = REGISTERS_TO_NATIVE_NONVOLATILE[i - REGISTERS_TO_NATIVE_VOLATILE.len()];
        i += 1;
    }
    out
};

const VECTORS_TO_NATIVE: &[(VMVector, AsmRegisterYmm, AsmRegisterXmm)] = &[
    (VMVector::Ymm0, ymm0, xmm0),
    (VMVector::Ymm1, ymm1, xmm1),
    (VMVector::Ymm2, ymm2, xmm2),
    (VMVector::Ymm3, ymm3, xmm3),
    (VMVector::Ymm4, ymm4, xmm4),
    (VMVector::Ymm5, ymm5, xmm5),
    (VMVector::Ymm6, ymm6, xmm6),
    (VMVector::Ymm7, ymm7, xmm7),
    (VMVector::Ymm8, ymm8, xmm8),
    (VMVector::Ymm9, ymm9, xmm9),
    (VMVector::Ymm10, ymm10, xmm10),
    (VMVector::Ymm11, ymm11, xmm11),
    (VMVector::Ymm12, ymm12, xmm12),
    (VMVector::Ymm13, ymm13, xmm13),
    (VMVector::Ymm14, ymm14, xmm14),
    (VMVector::Ymm15, ymm15, xmm15),
];
