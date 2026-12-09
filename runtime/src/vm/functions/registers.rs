use iced_x86::code_asm::{r12, rax, rcx, rdx};

use crate::{
    runtime::Runtime,
    vm::{
        utils::register, REGISTERS_TO_NATIVE, REGISTERS_TO_NATIVE_NONVOLATILE,
        REGISTERS_TO_NATIVE_VOLATILE,
    },
};

pub(crate) fn capture(rt: &mut Runtime) {
    for (dst, src) in REGISTERS_TO_NATIVE {
        // mov [r12 + ...], ...
        register::store(rt, r12, dst, src);
    }
    // ret
    rt.asm.ret().unwrap();
}

pub(crate) fn capture_volatile(rt: &mut Runtime) {
    for &(dst, src) in REGISTERS_TO_NATIVE_VOLATILE {
        // mov [r12 + ...], ...
        register::store(rt, r12, dst, src);
    }
    // ret
    rt.asm.ret().unwrap();
}

pub(crate) fn capture_nonvolatile(rt: &mut Runtime) {
    for &(dst, src) in REGISTERS_TO_NATIVE_NONVOLATILE {
        // mov [r12 + ...], ...
        register::store(rt, r12, dst, src);
    }
    // ret
    rt.asm.ret().unwrap();
}

pub(crate) fn restore(rt: &mut Runtime) {
    for (src, dst) in REGISTERS_TO_NATIVE {
        // mov ..., [r12 + ...]
        register::load(rt, r12, dst, src);
    }
    // ret
    rt.asm.ret().unwrap();
}

pub(crate) fn copy(rt: &mut Runtime) {
    for (reg, _) in REGISTERS_TO_NATIVE {
        // mov rax, [rcx + ...]
        register::load(rt, rcx, rax, reg);
        // mov [rdx + ...], rax
        register::store(rt, rdx, reg, rax);
    }
    // ret
    rt.asm.ret().unwrap();
}
