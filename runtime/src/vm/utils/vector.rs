use crate::{runtime::Runtime, vm::bytecode::VMVector};
use iced_x86::code_asm::{ptr, AsmRegister64, AsmRegisterXmm, AsmRegisterYmm};

pub(crate) fn load_128(rt: &mut Runtime, base: AsmRegister64, src: VMVector, dst: AsmRegisterXmm) {
    rt.asm
        .movups(dst, ptr(base + rt.mapper.index(src) as i32 * 32))
        .unwrap();
}

pub(crate) fn store_128(rt: &mut Runtime, base: AsmRegister64, src: AsmRegisterXmm, dst: VMVector) {
    rt.asm
        .movups(ptr(base + rt.mapper.index(dst) as i32 * 32), src)
        .unwrap();
}

pub(crate) fn load_256(rt: &mut Runtime, base: AsmRegister64, src: VMVector, dst: AsmRegisterYmm) {
    rt.asm
        .vmovups(dst, ptr(base + rt.mapper.index(src) as i32 * 32))
        .unwrap();
}

pub(crate) fn store_256(rt: &mut Runtime, base: AsmRegister64, src: AsmRegisterYmm, dst: VMVector) {
    rt.asm
        .vmovups(ptr(base + rt.mapper.index(dst) as i32 * 32), src)
        .unwrap();
}
