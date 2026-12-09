use iced_x86::code_asm::{ptr, r12, r13, r14, r8, rax, rcx, rdx, rsp};

use crate::{
    mapper::Mappable,
    runtime::{ImportDef, Runtime},
    vm::{
        bytecode::{VMRegister, VMVector},
        utils::register,
    },
    VM_SCRATCH_SIZE, VM_STACK_SIZE,
};

pub(crate) fn create(rt: &mut Runtime) {
    // push r12
    rt.asm.push(r12).unwrap();
    // push r13
    rt.asm.push(r13).unwrap();
    // push r14
    rt.asm.push(r14).unwrap();

    // sub rsp, 0x20
    rt.asm.sub(rsp, 0x20).unwrap();

    // mov rcx, [...]; call ...
    rt.resolve(ImportDef::GetProcessHeap);
    // call rax
    rt.asm.call(rax).unwrap();
    // mov r12, rax
    rt.asm.mov(r12, rax).unwrap();

    // mov rcx, [...]; call ...
    rt.resolve(ImportDef::RtlAllocateHeap);
    // mov r13, rax
    rt.asm.mov(r13, rax).unwrap();

    // mov rcx, r12
    rt.asm.mov(rcx, r12).unwrap();
    // mov rdx, 0x00000008 -> HEAP_ZERO_MEMORY
    rt.asm.mov(rdx, 0x00000008u64).unwrap();
    // mov r8, ...
    rt.asm.mov(r8, (VMRegister::COUNT * 8) as u64).unwrap();
    // call r13
    rt.asm.call(r13).unwrap();
    // mov r14, rax
    rt.asm.mov(r14, rax).unwrap();

    // mov rcx, r12
    rt.asm.mov(rcx, r12).unwrap();
    // mov rdx, 0x00000008 -> HEAP_ZERO_MEMORY
    rt.asm.mov(rdx, 0x00000008u64).unwrap();
    // mov r8, ...
    rt.asm.mov(r8, (VMVector::COUNT * 32) as u64).unwrap();
    // call r13
    rt.asm.call(r13).unwrap();
    // mov [r14 + ...], rax
    register::store(rt, r14, VMRegister::VVector, rax);

    // mov rcx, r12
    rt.asm.mov(rcx, r12).unwrap();
    // mov rdx, 0x00000008 -> HEAP_ZERO_MEMORY
    rt.asm.mov(rdx, 0x00000008u64).unwrap();
    // mov r8, ...
    rt.asm.mov(r8, VM_STACK_SIZE).unwrap();
    // call r13
    rt.asm.call(r13).unwrap();
    // add rax, ...
    rt.asm.add(rax, VM_STACK_SIZE as i32).unwrap();
    // mov [r14 + ...], rax
    register::store(rt, r14, VMRegister::VStack, rax);

    // mov rcx, r12
    rt.asm.mov(rcx, r12).unwrap();
    // mov rdx, 0x00000008 -> HEAP_ZERO_MEMORY
    rt.asm.mov(rdx, 0x00000008u64).unwrap();
    // mov r8, ...
    rt.asm.mov(r8, VM_SCRATCH_SIZE).unwrap();
    // call r13
    rt.asm.call(r13).unwrap();
    // add rax, ...
    rt.asm.add(rax, VM_SCRATCH_SIZE as i32).unwrap();
    // mov [r14 + ...], rax
    register::store(rt, r14, VMRegister::VScratch, rax);

    // mov rax, gs:[0x60] -> PEB *TEB->ProcessEnvironmentBlock
    rt.asm.mov(rax, ptr(0x60).gs()).unwrap();
    // mov rax, [rax + 0x10] -> PVOID PEB->ImageBaseAddress
    rt.asm.mov(rax, ptr(rax + 0x10)).unwrap();
    // mov [r14 + ...], rax
    register::store(rt, r14, VMRegister::VImage, rax);

    // mov rax, r14
    rt.asm.mov(rax, r14).unwrap();

    // add rsp, 0x20
    rt.asm.add(rsp, 0x20).unwrap();

    // pop r14
    rt.asm.pop(r14).unwrap();
    // pop r13
    rt.asm.pop(r13).unwrap();
    // pop r12
    rt.asm.pop(r12).unwrap();
    // ret
    rt.asm.ret().unwrap();
}

pub(crate) fn delete(rt: &mut Runtime) {
    // push r12
    rt.asm.push(r12).unwrap();
    // push r13
    rt.asm.push(r13).unwrap();
    // push r14
    rt.asm.push(r14).unwrap();

    // sub rsp, 0x20
    rt.asm.sub(rsp, 0x20).unwrap();

    // mov r12, rcx
    rt.asm.mov(r12, rcx).unwrap();

    // mov rcx, [...]; call ...
    rt.resolve(ImportDef::GetProcessHeap);
    // call rax
    rt.asm.call(rax).unwrap();
    // mov r13, rax
    rt.asm.mov(r13, rax).unwrap();

    // mov rcx, [...]; call ...
    rt.resolve(ImportDef::RtlFreeHeap);
    // mov r14, rax
    rt.asm.mov(r14, rax).unwrap();

    // mov rcx, r13
    rt.asm.mov(rcx, r13).unwrap();
    // xor rdx, rdx
    rt.asm.xor(rdx, rdx).unwrap();
    // mov r8, [r12 + ...]
    register::load(rt, r12, r8, VMRegister::VStack);
    // sub r8, ...
    rt.asm.sub(r8, VM_STACK_SIZE as i32).unwrap();
    // call r14
    rt.asm.call(r14).unwrap();

    // mov rcx, r13
    rt.asm.mov(rcx, r13).unwrap();
    // xor rdx, rdx
    rt.asm.xor(rdx, rdx).unwrap();
    // mov r8, [r12 + ...]
    register::load(rt, r12, r8, VMRegister::VScratch);
    // sub r8, ...
    rt.asm.sub(r8, VM_SCRATCH_SIZE as i32).unwrap();
    // call r14
    rt.asm.call(r14).unwrap();

    // mov rcx, r13
    rt.asm.mov(rcx, r13).unwrap();
    // xor rdx, rdx
    rt.asm.xor(rdx, rdx).unwrap();
    // mov r8, [r12 + ...]
    register::load(rt, r12, r8, VMRegister::VVector);
    // call r14
    rt.asm.call(r14).unwrap();

    // mov rcx, r13
    rt.asm.mov(rcx, r13).unwrap();
    // xor rdx, rdx
    rt.asm.xor(rdx, rdx).unwrap();
    // mov r8, r12
    rt.asm.mov(r8, r12).unwrap();
    // call r14
    rt.asm.call(r14).unwrap();

    // add rsp, 0x20
    rt.asm.add(rsp, 0x20).unwrap();

    // pop r14
    rt.asm.pop(r14).unwrap();
    // pop r13
    rt.asm.pop(r13).unwrap();
    // pop r12
    rt.asm.pop(r12).unwrap();
    // ret
    rt.asm.ret().unwrap();
}
