use iced_x86::code_asm::{r12, rax, rcx, rdx, rsp};

use crate::{
    runtime::{FnDef, Runtime},
    vm::{bytecode::VMRegister, utils::register},
};

pub(crate) fn build(rt: &mut Runtime) {
    let mut fallthrough = rt.asm.create_label();
    let mut restore = rt.asm.create_label();

    // mov rsp, [r12 + ...]
    register::load(rt, r12, rsp, VMRegister::Rsp);

    // mov rax, [r12 + ...]
    register::load(rt, r12, rax, VMRegister::R12);
    // mov [r12 + ...], rax
    register::store(rt, r12, VMRegister::R12, rax);

    // cmp [r12 + ...], 0x0
    register::cmp_with_native(rt, r12, VMRegister::NBranch, 0x0);

    // je ...
    rt.asm.je(fallthrough).unwrap();

    // push [r12 + ...]
    register::push(rt, r12, VMRegister::NBranch);
    // jmp ...
    rt.asm.jmp(restore).unwrap();

    rt.asm.set_label(&mut fallthrough).unwrap();
    {
        // push [r12 + ...]
        register::push(rt, r12, VMRegister::NExit);
    }

    rt.asm.set_label(&mut restore).unwrap();
    {
        // mov rax, [r12 + ...]
        register::load(rt, r12, rax, VMRegister::Flags);

        register::unpack(rt, rax, rcx, rdx);

        // push rcx
        rt.asm.push(rcx).unwrap();
        // popfq
        rt.asm.popfq().unwrap();

        // call ...
        rt.asm
            .call(rt.function_labels[&FnDef::VmVectorsRestore])
            .unwrap();
        // call ...
        rt.asm
            .call(rt.function_labels[&FnDef::VmRegistersRestore])
            .unwrap();

        // mov r12, [r12 + ...]
        register::load(rt, r12, r12, VMRegister::R12);
    }

    // ret
    rt.asm.ret().unwrap();
}
