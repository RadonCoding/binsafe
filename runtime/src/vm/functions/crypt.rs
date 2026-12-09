use iced_x86::code_asm::{
    al, byte_ptr, cl, eax, ecx, edi, edx, esi, ptr, qword_ptr, r12, r13, r14, r15, r8, r8d, r9d,
    rax, rbx, rcx, rdi, rdx, rsi, word_ptr,
};

use crate::{
    runtime::{DataDef, FnDef, Runtime},
    vm::{
        bytecode::VMRegister,
        utils::{self},
    },
    VM_CIPHER_ROUNDS,
};

// void (bool)
pub(crate) fn build(rt: &mut Runtime) {
    let mut spin_current_decrypt = rt.asm.create_label();
    let mut acquire_current_decrypt = rt.asm.create_label();

    let mut spin_current_encrypt = rt.asm.create_label();
    let mut acquire_current_encrypt = rt.asm.create_label();

    let mut check_key = rt.asm.create_label();

    let mut spin_previous = rt.asm.create_label();
    let mut acquire_previous = rt.asm.create_label();

    let mut derive_key = rt.asm.create_label();
    let mut start_key = rt.asm.create_label();
    let mut save_key = rt.asm.create_label();
    let mut stream = rt.asm.create_label();
    let mut crypt_loop = rt.asm.create_label();
    let mut round_loop = rt.asm.create_label();
    let mut unlock = rt.asm.create_label();
    let mut finish_encrypt = rt.asm.create_label();
    let mut finish_decrypt = rt.asm.create_label();
    let mut epilogue = rt.asm.create_label();

    // push r13
    rt.asm.push(r13).unwrap();
    // push r14
    rt.asm.push(r14).unwrap();
    // push r15
    rt.asm.push(r15).unwrap();
    // push rbx
    rt.asm.push(rbx).unwrap();
    // push rsi
    rt.asm.push(rsi).unwrap();
    // push rdi
    rt.asm.push(rdi).unwrap();

    // mov r13, rcx
    rt.asm.mov(r13, rcx).unwrap();

    // mov r14, [r12 + ...]
    utils::register::load(rt, r12, r14, VMRegister::BPointer);
    // mov r15, [r12 + ...]
    utils::register::load(rt, r12, r15, VMRegister::BLength);

    // lea rbx, [r14 + 0x4]
    rt.asm.lea(rbx, ptr(r14 + 0x4)).unwrap();

    // +8 for integrity +7 for alignment:
    // add r15, 0x8 + 0x7
    rt.asm.add(r15, 0x8 + 0x7).unwrap();
    // and r15, -0x8
    rt.asm.and(r15, -0x8).unwrap();
    // add r15, rbx
    rt.asm.add(r15, rbx).unwrap();

    // xor eax, eax
    rt.asm.xor(eax, eax).unwrap();

    // Skip blocks that are decrypted but not locked (state=1) (lock=0):
    // cmp [r15], 0x0001
    rt.asm.cmp(word_ptr(r15), 0x0001).unwrap();
    // je ...
    rt.asm.je(epilogue).unwrap();

    // test r13, r13
    rt.asm.test(r13, r13).unwrap();
    // jnz ...
    rt.asm.jnz(spin_current_decrypt).unwrap();

    // ENCRYPTION
    {
        // mov ecx, [...]
        rt.asm
            .mov(ecx, ptr(rt.data_labels[&DataDef::VmKeyTlsIndex]))
            .unwrap();
        // cmp gs:[0x1480 + rcx * 8], 0x0
        rt.asm.cmp(qword_ptr(0x1480 + rcx * 8).gs(), 0x0).unwrap();
        // jne ...
        rt.asm.jne(spin_current_encrypt).unwrap();

        // lock dec [r15 + 0x1]
        rt.asm.lock().dec(byte_ptr(r15 + 0x1)).unwrap();

        // jmp ...
        rt.asm.jmp(epilogue).unwrap();

        rt.asm.set_label(&mut spin_current_encrypt).unwrap();
        {
            // cmp [r15 + 0x1], 0x1
            rt.asm.cmp(byte_ptr(r15 + 0x1), 0x1).unwrap();
            // pause
            rt.asm.pause().unwrap();
            // jne ...
            rt.asm.jne(spin_current_encrypt).unwrap();
        }

        rt.asm.set_label(&mut acquire_current_encrypt).unwrap();
        {
            // mov al, 0x1
            rt.asm.mov(al, 0x1).unwrap();
            // mov cl, 0xff
            rt.asm.mov(cl, 0xff).unwrap();
            // lock cmpxchg [r15 + 0x1], cl
            rt.asm.lock().cmpxchg(byte_ptr(r15 + 0x1), cl).unwrap();
            // jne ...
            rt.asm.jne(spin_current_encrypt).unwrap();
        }

        // mov ecx, [...]
        rt.asm
            .mov(ecx, ptr(rt.data_labels[&DataDef::VmKeyTlsIndex]))
            .unwrap();
        // mov rcx, gs:[0x1480 + rcx * 8]
        rt.asm.mov(rcx, ptr(0x1480 + rcx * 8).gs()).unwrap();

        // jmp ...
        rt.asm.jmp(stream).unwrap();
    }

    // DECRYPTION
    {
        rt.asm.set_label(&mut spin_current_decrypt).unwrap();
        {
            // cmp [r15 + 0x1], 0xff
            rt.asm.cmp(byte_ptr(r15 + 0x1), 0xff).unwrap();
            // pause
            rt.asm.pause().unwrap();
            // je ...
            rt.asm.je(spin_current_decrypt).unwrap();
        }

        rt.asm.set_label(&mut acquire_current_decrypt).unwrap();
        {
            // mov al, 0x00
            rt.asm.mov(al, 0x00).unwrap();
            // mov cl, 0xff
            rt.asm.mov(cl, 0xff).unwrap();
            // lock cmpxchg [r15 + 0x1], cl
            rt.asm.lock().cmpxchg(byte_ptr(r15 + 0x1), cl).unwrap();

            // je ...
            rt.asm.je(check_key).unwrap();

            // cmp al, 0xff
            rt.asm.cmp(al, 0xff).unwrap();
            // je ...
            rt.asm.je(spin_current_decrypt).unwrap();

            // mov cl, al
            rt.asm.mov(cl, al).unwrap();
            // inc cl
            rt.asm.inc(cl).unwrap();
            // lock cmpxchg [r15 + 0x1], cl
            rt.asm.lock().cmpxchg(byte_ptr(r15 + 0x1), cl).unwrap();

            // jne ...
            rt.asm.jne(spin_current_decrypt).unwrap();

            // mov eax, 0x1
            rt.asm.mov(eax, 0x1).unwrap();
            // jmp ...
            rt.asm.jmp(epilogue).unwrap();
        }

        rt.asm.set_label(&mut check_key).unwrap();
        {
            // lea rax, [...]
            rt.asm
                .lea(rax, ptr(rt.data_labels[&DataDef::VmCodeStart]))
                .unwrap();
            // movsxd rcx, [rax]
            rt.asm.movsxd(rcx, ptr(rax)).unwrap();
            // add rax, rcx
            rt.asm.add(rax, rcx).unwrap();
            // cmp r14, rax
            rt.asm.cmp(r14, rax).unwrap();
            // je ...
            rt.asm.je(start_key).unwrap();

            // Skip blocks that are decrypted but not locked (state=1) (lock=0):
            // cmp [r14 - 0x2], 0x0001
            rt.asm.cmp(word_ptr(r14 - 0x2), 0x0001).unwrap();
            // je ...
            rt.asm.je(derive_key).unwrap();
        }

        rt.asm.set_label(&mut spin_previous).unwrap();
        {
            // cmp byte [r14 - 0x1], 0x0
            rt.asm.cmp(byte_ptr(r14 - 0x1), 0x0).unwrap();
            // pause
            rt.asm.pause().unwrap();
            // jne ...
            rt.asm.jne(spin_previous).unwrap();
        }

        rt.asm.set_label(&mut acquire_previous).unwrap();
        {
            // mov al, 0x00
            rt.asm.mov(al, 0x00).unwrap();
            // mov cl, 0xff
            rt.asm.mov(cl, 0xff).unwrap();
            // lock cmpxchg [r14 - 0x1], cl
            rt.asm.lock().cmpxchg(byte_ptr(r14 - 0x1), cl).unwrap();
            // jne ...
            rt.asm.jne(spin_previous).unwrap();
        }

        rt.asm.set_label(&mut derive_key).unwrap();
        {
            // lea rcx, [...]
            rt.asm
                .lea(rcx, ptr(rt.data_labels[&DataDef::VmAttestationDerive]))
                .unwrap();
            // movsxd rax, [rcx]
            rt.asm.movsxd(rax, ptr(rcx)).unwrap();
            // add rcx, rax
            rt.asm.add(rcx, rax).unwrap();
            // mov rdx, r14
            rt.asm.mov(rdx, r14).unwrap();
            // call ...
            rt.asm.call(rt.function_labels[&FnDef::VmInvoke]).unwrap();

            // mov rcx, rax
            rt.asm.mov(rcx, rax).unwrap();

            // cmp [r14 - 0x2], 0x0001
            rt.asm.cmp(word_ptr(r14 - 0x2), 0x0001).unwrap();
            // je ...
            rt.asm.je(save_key).unwrap();

            // Release lock on the previous block:
            // mov [r14 - 0x1], 0x0
            rt.asm.mov(byte_ptr(r14 - 0x1), 0x0).unwrap();

            // jmp ...
            rt.asm.jmp(save_key).unwrap();
        }

        rt.asm.set_label(&mut start_key).unwrap();
        {
            // lea rcx, [...]
            rt.asm
                .lea(rcx, ptr(rt.data_labels[&DataDef::VmAttestationDerive]))
                .unwrap();
            // movsxd rax, [rcx]
            rt.asm.movsxd(rax, ptr(rcx)).unwrap();
            // add rcx, rax
            rt.asm.add(rcx, rax).unwrap();
            // mov rdx, r14
            rt.asm.mov(rdx, r14).unwrap();
            // call ...
            rt.asm.call(rt.function_labels[&FnDef::VmInvoke]).unwrap();

            // mov rcx, rax
            rt.asm.mov(rcx, rax).unwrap();
        }

        rt.asm.set_label(&mut save_key).unwrap();
        {
            // mov eax, [...]
            rt.asm
                .mov(eax, ptr(rt.data_labels[&DataDef::VmKeyTlsIndex]))
                .unwrap();
            // mov gs:[0x1480 + rax * 8], rcx
            rt.asm.mov(ptr(0x1480 + rax * 8).gs(), rcx).unwrap();
        }
    }

    rt.asm.set_label(&mut stream).unwrap();
    {
        // xor r8, r8
        rt.asm.xor(r8, r8).unwrap();
    }

    rt.asm.set_label(&mut crypt_loop).unwrap();
    {
        // cmp rbx, r15
        rt.asm.cmp(rbx, r15).unwrap();
        // je ...
        rt.asm.je(unlock).unwrap();

        // SPECK-64/128 keystream of the counter, keyed by the block key:
        // mov r9d, ecx
        rt.asm.mov(r9d, ecx).unwrap();
        // mov rdi, rcx
        rt.asm.mov(rdi, rcx).unwrap();
        // shr rdi, 0x20
        rt.asm.shr(rdi, 0x20).unwrap();
        // mov rsi, r8
        rt.asm.mov(rsi, r8).unwrap();
        // shr rsi, 0x20
        rt.asm.shr(rsi, 0x20).unwrap();
        // mov edx, r8d
        rt.asm.mov(edx, r8d).unwrap();
        // xor eax, eax
        rt.asm.xor(eax, eax).unwrap();

        rt.asm.set_label(&mut round_loop).unwrap();
        {
            // ror esi, 0x8
            rt.asm.ror(esi, 8u32).unwrap();
            // add esi, edx
            rt.asm.add(esi, edx).unwrap();
            // xor esi, r9d
            rt.asm.xor(esi, r9d).unwrap();
            // rol edx, 0x3
            rt.asm.rol(edx, 3u32).unwrap();
            // xor edx, esi
            rt.asm.xor(edx, esi).unwrap();

            // ror edi, 0x8
            rt.asm.ror(edi, 8u32).unwrap();
            // add edi, r9d
            rt.asm.add(edi, r9d).unwrap();
            // xor edi, eax
            rt.asm.xor(edi, eax).unwrap();
            // rol r9d, 0x3
            rt.asm.rol(r9d, 3u32).unwrap();
            // xor r9d, edi
            rt.asm.xor(r9d, edi).unwrap();

            // inc eax
            rt.asm.inc(eax).unwrap();
            // cmp eax, ...
            rt.asm.cmp(eax, VM_CIPHER_ROUNDS as i32).unwrap();
            // jb ...
            rt.asm.jb(round_loop).unwrap();
        }

        // shl rsi, 0x20
        rt.asm.shl(rsi, 0x20).unwrap();
        // mov eax, edx
        rt.asm.mov(eax, edx).unwrap();
        // or rsi, rax
        rt.asm.or(rsi, rax).unwrap();
        // xor [rbx], rsi
        rt.asm.xor(ptr(rbx), rsi).unwrap();

        // add rbx, 0x8
        rt.asm.add(rbx, 0x8).unwrap();
        // inc r8
        rt.asm.inc(r8).unwrap();
        // jmp ...
        rt.asm.jmp(crypt_loop).unwrap();
    }

    rt.asm.set_label(&mut unlock).unwrap();
    {
        // test r13, r13
        rt.asm.test(r13, r13).unwrap();
        // jnz ...
        rt.asm.jnz(finish_decrypt).unwrap();
    }

    rt.asm.set_label(&mut finish_encrypt).unwrap();
    {
        // Release reference on the current block and mark as encrypted:
        // mov [r15], 0x0
        rt.asm.mov(word_ptr(r15), 0x0).unwrap();

        // mov ecx, [...]
        rt.asm
            .mov(ecx, ptr(rt.data_labels[&DataDef::VmKeyTlsIndex]))
            .unwrap();
        // mov gs:[0x1480 + rcx * 8], 0x0
        rt.asm.mov(qword_ptr(0x1480 + rcx * 8).gs(), 0x0).unwrap();

        // xor eax, eax
        rt.asm.xor(eax, eax).unwrap();

        // jmp ...
        rt.asm.jmp(epilogue).unwrap();
    }

    rt.asm.set_label(&mut finish_decrypt).unwrap();
    {
        // Acquire reference on the current block and mark as decrypted:
        // mov [r15], 0x0101
        rt.asm.mov(word_ptr(r15), 0x0101).unwrap();

        // mov eax, 0x1
        rt.asm.mov(eax, 0x1).unwrap();
    }

    rt.asm.set_label(&mut epilogue).unwrap();
    {
        // pop rsi
        rt.asm.pop(rsi).unwrap();
        // pop rdi
        rt.asm.pop(rdi).unwrap();
        // pop rbx
        rt.asm.pop(rbx).unwrap();
        // pop r15
        rt.asm.pop(r15).unwrap();
        // pop r14
        rt.asm.pop(r14).unwrap();
        // pop r13
        rt.asm.pop(r13).unwrap();
        // ret
        rt.asm.ret().unwrap();
    }
}
