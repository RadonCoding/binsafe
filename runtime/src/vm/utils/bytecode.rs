use crate::runtime::Runtime;
use iced_x86::code_asm::{byte_ptr, ptr, word_ptr, AsmRegister32, AsmRegister64};

/// `movzx {to}, [{base}]`; `inc {base}`
pub(crate) fn read_byte_zx(rt: &mut Runtime, base: AsmRegister64, to: AsmRegister32) {
    // movzx ..., [...]
    rt.asm.movzx(to, byte_ptr(base)).unwrap();
    // inc ...
    rt.asm.inc(base).unwrap();
}

/// `movzx {to}, [{base}]`; `add {base}, 0x2`
pub(crate) fn read_word_zx(rt: &mut Runtime, base: AsmRegister64, to: AsmRegister32) {
    // movzx ..., [...]
    rt.asm.movzx(to, word_ptr(base)).unwrap();
    // add ..., 0x2
    rt.asm.add(base, 0x2).unwrap();
}

/// `mov {to}, [{base}]`; `add {base}, 0x4`
pub(crate) fn read_dword(rt: &mut Runtime, base: AsmRegister64, to: AsmRegister32) {
    // mov ..., [...]
    rt.asm.mov(to, ptr(base)).unwrap();
    // add ..., 0x4
    rt.asm.add(base, 0x4).unwrap();
}

/// `mov {to}, [{base}]`; `add {base}, 0x8`
pub(crate) fn read_qword(rt: &mut Runtime, base: AsmRegister64, to: AsmRegister64) {
    // mov ..., [...]
    rt.asm.mov(to, ptr(base)).unwrap();
    // add ..., 0x8
    rt.asm.add(base, 0x8).unwrap();
}
