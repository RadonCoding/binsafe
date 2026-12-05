use crate::{
    mapper::Mappable,
    runtime::Runtime,
    vm::bytecode::{Flag, VMRegister},
};

use iced_x86::code_asm::{
    asm_traits::{CodeAsmAdd, CodeAsmCmp, CodeAsmImul2, CodeAsmMov, CodeAsmSub},
    ptr, qword_ptr, AsmMemoryOperand, AsmRegister64, CodeAssembler,
};

pub fn pack(rt: &mut Runtime, src: AsmRegister64, dst: AsmRegister64, tmp: AsmRegister64) {
    // xor ..., ...
    rt.asm.xor(dst, dst).unwrap();

    for &flag in Flag::VARIANTS {
        let from = flag.native();
        let to = rt.mapper.index(flag) as i32;

        // mov ..., ...
        rt.asm.mov(tmp, src).unwrap();

        if from > 0 {
            // shr ..., ...
            rt.asm.shr(tmp, from).unwrap();
        }

        // and ..., 0x1
        rt.asm.and(tmp, 0x1).unwrap();

        if to > 0 {
            // shl ..., ...
            rt.asm.shl(tmp, to).unwrap();
        }

        // or ..., ...
        rt.asm.or(dst, tmp).unwrap();
    }
}

pub fn unpack(rt: &mut Runtime, src: AsmRegister64, dst: AsmRegister64, tmp: AsmRegister64) {
    // xor ..., ...
    rt.asm.xor(dst, dst).unwrap();

    for &flag in Flag::VARIANTS {
        let from = rt.mapper.index(flag) as i32;
        let to = flag.native();

        // mov ..., ...
        rt.asm.mov(tmp, src).unwrap();

        if from > 0 {
            // shr ..., ...
            rt.asm.shr(tmp, from).unwrap();
        }

        // and ..., 0x1
        rt.asm.and(tmp, 0x1).unwrap();

        if to > 0 {
            // shl ..., ...
            rt.asm.shl(tmp, to).unwrap();
        }

        // or ..., ...
        rt.asm.or(dst, tmp).unwrap();
    }
}

pub fn load<T>(rt: &mut Runtime, base: AsmRegister64, dst: T, src: VMRegister)
where
    CodeAssembler: CodeAsmMov<T, AsmMemoryOperand>,
{
    // mov ..., [...]
    rt.asm
        .mov(dst, ptr(base + rt.mapper.index(src) as i32 * 8))
        .unwrap();
}

pub fn store<T>(rt: &mut Runtime, base: AsmRegister64, dst: VMRegister, src: T)
where
    CodeAssembler: CodeAsmMov<AsmMemoryOperand, T>,
{
    // mov [...], ...
    rt.asm
        .mov(qword_ptr(base + rt.mapper.index(dst) as i32 * 8), src)
        .unwrap();
}

pub fn add_to_virtual<T>(rt: &mut Runtime, base: AsmRegister64, dst: VMRegister, src: T)
where
    CodeAssembler: CodeAsmAdd<AsmMemoryOperand, T>,
{
    // add [...], ...
    rt.asm
        .add(qword_ptr(base + rt.mapper.index(dst) as i32 * 8), src)
        .unwrap();
}

pub fn sub_from_virtual<T>(rt: &mut Runtime, base: AsmRegister64, dst: VMRegister, src: T)
where
    CodeAssembler: CodeAsmSub<AsmMemoryOperand, T>,
{
    // sub [...], ...
    rt.asm
        .sub(qword_ptr(base + rt.mapper.index(dst) as i32 * 8), src)
        .unwrap();
}

pub fn sub_from_native<T>(rt: &mut Runtime, base: AsmRegister64, dst: T, src: VMRegister)
where
    CodeAssembler: CodeAsmSub<T, AsmMemoryOperand>,
{
    // sub ..., [...]
    rt.asm
        .sub(dst, ptr(base + rt.mapper.index(src) as i32 * 8))
        .unwrap();
}

pub fn cmp_with_native<T>(rt: &mut Runtime, base: AsmRegister64, dst: VMRegister, src: T)
where
    CodeAssembler: CodeAsmCmp<AsmMemoryOperand, T>,
{
    // cmp [...], ...
    rt.asm
        .cmp(qword_ptr(base + rt.mapper.index(dst) as i32 * 8), src)
        .unwrap();
}

pub fn imul_with_virtual<T>(rt: &mut Runtime, base: AsmRegister64, dst: T, src: VMRegister)
where
    CodeAssembler: CodeAsmImul2<T, AsmMemoryOperand>,
{
    // imul ..., [...]
    rt.asm
        .imul_2(dst, ptr(base + rt.mapper.index(src) as i32 * 8))
        .unwrap();
}

pub fn push(rt: &mut Runtime, base: AsmRegister64, dst: VMRegister) {
    // push [...]
    rt.asm
        .push(qword_ptr(base + rt.mapper.index(dst) as i32 * 8))
        .unwrap();
}

pub fn pop(rt: &mut Runtime, base: AsmRegister64, dst: VMRegister) {
    // pop [...]
    rt.asm
        .pop(qword_ptr(base + rt.mapper.index(dst) as i32 * 8))
        .unwrap();
}
