use iced_x86::code_asm::{ptr, r12, r13, r13d, r14, r15, rax, rbp, rbx, rcx, rdi, rdx, rsi, rsp};

use crate::{
    runtime::{DataDef, FnDef, Runtime},
    vm::{
        bytecode::VMRegister,
        utils::{register, scratch},
    },
};

pub(crate) fn build(rt: &mut Runtime) {
    let mut initialized = rt.asm.create_label();

    let mut execute_loop = rt.asm.create_label();
    let mut execute_continue = rt.asm.create_label();

    let mut epilogue = rt.asm.create_label();

    // push rbx
    rt.asm.push(rbx).unwrap();
    // push rbp
    rt.asm.push(rbp).unwrap();
    // push rsi
    rt.asm.push(rsi).unwrap();
    // push rdi
    rt.asm.push(rdi).unwrap();
    // push r12
    rt.asm.push(r12).unwrap();
    // push r13
    rt.asm.push(r13).unwrap();
    // push r14
    rt.asm.push(r14).unwrap();
    // push r15
    rt.asm.push(r15).unwrap();

    // sub rsp, 0x28
    rt.asm.sub(rsp, 0x28).unwrap();

    // mov r14, rcx
    rt.asm.mov(r14, rcx).unwrap();
    // mov r15, rdx
    rt.asm.mov(r15, rdx).unwrap();

    // mov r13, [r12 + ...]
    register::load(rt, r12, r13, VMRegister::VShadow);
    // test r13, r13
    rt.asm.test(r13, r13).unwrap();
    // jnz ...
    rt.asm.jnz(initialized).unwrap();

    // call ...
    rt.asm
        .call(rt.function_labels[&FnDef::VmContextCreate])
        .unwrap();
    // mov r13, rax
    rt.asm.mov(r13, rax).unwrap();

    // mov [r12 + ...], r13
    register::store(rt, r12, VMRegister::VShadow, r13);

    rt.asm.set_label(&mut initialized).unwrap();

    // mov r12, r13
    rt.asm.mov(r12, r13).unwrap();

    // mov [r12 + ...], r12
    register::store(rt, r12, VMRegister::R12, r12);

    // mov [r12 + ...], r14
    register::store(rt, r12, VMRegister::BPointer, r14);
    // mov [r12 + ...], r15
    register::store(rt, r12, VMRegister::Vg0, r15);

    // lea rax, [...]
    rt.asm.lea(rax, ptr(execute_continue)).unwrap();
    // mov [r12 + ...], rax
    register::store(rt, r12, VMRegister::NExit, rax);

    // push [r12 + ...]
    register::push(rt, r12, VMRegister::VStack);
    // pop [r12 + ...]
    register::pop(rt, r12, VMRegister::Rsp);

    rt.asm.set_label(&mut execute_loop).unwrap();
    {
        // mov r13d, [...]
        rt.asm
            .mov(r13d, ptr(rt.data_labels[&DataDef::VmRegistersTlsIndex]))
            .unwrap();
        // mov r13, gs:[0x1480 + r13*8]
        rt.asm.mov(r13, ptr(0x1480 + r13 * 8).gs()).unwrap();

        // store rsp
        scratch::store(rt, r13, rsp);

        // call ...
        rt.asm.call(rt.function_labels[&FnDef::VmDispatch]).unwrap();

        // jmp ...
        rt.asm.jmp(rt.function_labels[&FnDef::VmExit]).unwrap();

        rt.asm.set_label(&mut execute_continue).unwrap();

        // call ...
        rt.asm
            .call(rt.function_labels[&FnDef::VmRegistersCaptureVolatile])
            .unwrap();

        // mov [r12 + ...], rsp
        register::store(rt, r12, VMRegister::Rsp, rsp);

        // mov r13d, [...]
        rt.asm
            .mov(r13d, ptr(rt.data_labels[&DataDef::VmRegistersTlsIndex]))
            .unwrap();
        // mov r13, gs:[0x1480 + r13*8]
        rt.asm.mov(r13, ptr(0x1480 + r13 * 8).gs()).unwrap();

        // load rsp
        scratch::load(rt, r13, rsp);

        // cmp [r12 + ...], 0x0
        register::cmp_with_native(rt, r12, VMRegister::BResume, 0x0);
        // jne ...
        rt.asm.jne(execute_loop).unwrap();
    }

    rt.asm.set_label(&mut epilogue).unwrap();
    {
        // mov rax, [r12 + ...]
        register::load(rt, r12, rax, VMRegister::Vg0);

        // add rsp, 0x28
        rt.asm.add(rsp, 0x28).unwrap();

        // pop r15
        rt.asm.pop(r15).unwrap();
        // pop r14
        rt.asm.pop(r14).unwrap();
        // pop r13
        rt.asm.pop(r13).unwrap();
        // pop r12
        rt.asm.pop(r12).unwrap();
        // pop rdi
        rt.asm.pop(rdi).unwrap();
        // pop rsi
        rt.asm.pop(rsi).unwrap();
        // pop rbp
        rt.asm.pop(rbp).unwrap();
        // pop rbx
        rt.asm.pop(rbx).unwrap();
        // ret
        rt.asm.ret().unwrap();
    }
}
