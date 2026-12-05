use std::convert::TryInto;

use crate::engine::Engine;
use crate::protections::virtualization::attestation::*;
use exe::{Buffer, PE, RVA};
use runtime::mapper::Mappable;
use runtime::runtime::{DataDef, FnDef};
use runtime::vm::bytecode::{VMRegister, VMSegment, VMWidth};
use runtime::vm::encoders::Encode;

pub fn generate(engine: &mut Engine, expected: &mut u64) -> Vec<Box<dyn Encode>> {
    let mut hash = *expected;

    for &function in FnDef::VARIANTS.iter() {
        let rva = engine.rt.lookup(engine.rt.function_labels[&function]) as u32;
        let size = engine.rt.size(engine.rt.function_labels[&function]) as usize;

        if size == 0 {
            continue;
        }

        let offset = engine.pe.translate(RVA(rva).into()).unwrap();
        let bytes = engine.pe.read(offset, size).unwrap();

        let mut chunks = bytes.chunks_exact(size_of::<u64>());

        for chunk in &mut chunks {
            let word = u64::from_le_bytes(chunk.try_into().unwrap());
            hash = apply_lcg(engine, hash ^ word);
        }

        for &byte in chunks.remainder() {
            hash = apply_lcg(engine, hash ^ byte as u64);
        }
    }

    *expected = hash;

    let count = FnDef::VARIANTS.len();

    let functions = engine.rt.lookup(engine.rt.data_labels[&DataDef::Functions]) as i32;

    let mut instructions = Vec::<Box<dyn Encode>>::new();

    instructions.extend(foreach(
        engine,
        VMRegister::Rax,
        Bound::Immediate(count),
        1,
        |engine| {
            let mut outer = Vec::<Box<dyn Encode>>::new();

            outer.extend(load_memory(
                VMRegister::VImage,
                VMRegister::Rax,
                8,
                functions,
                VMSegment::None,
                VMWidth::Lower64,
            ));
            outer.extend(store_register(VMRegister::Rcx));

            outer.extend(load_register(VMRegister::Rcx));
            outer.extend(immediate(0x20));
            outer.extend(shr(None, None));
            outer.extend(store_register(VMRegister::Rdx));

            outer.extend(mask(Some(VMRegister::Rcx), 0xFFFF_FFFF));
            outer.extend(load_register(VMRegister::VImage));
            outer.extend(add(None, None));
            outer.extend(store_register(VMRegister::Rcx));

            outer.extend(mask(Some(VMRegister::Rdx), 7));
            outer.extend(store_register(VMRegister::R8));
            outer.extend(sub(Some(VMRegister::Rdx), Some(VMRegister::R8)));
            outer.extend(store_register(VMRegister::R9));

            outer.extend(foreach(
                engine,
                VMRegister::R10,
                Bound::Register(VMRegister::R9),
                8,
                |engine| {
                    let mut inner = Vec::<Box<dyn Encode>>::new();

                    inner.extend(load_register(VMRegister::Vp0));
                    inner.extend(load_memory(
                        VMRegister::Rcx,
                        VMRegister::R10,
                        1,
                        0,
                        VMSegment::None,
                        VMWidth::Lower64,
                    ));
                    inner.extend(xor(None, None));
                    inner.extend(register_lcg(engine, None));
                    inner.extend(store_register(VMRegister::Vp0));

                    inner
                },
            ));

            outer.extend(compute_memory(
                VMRegister::Rcx,
                VMRegister::R9,
                1,
                0,
                VMSegment::None,
            ));
            outer.extend(store_register(VMRegister::Rdx));

            outer.extend(foreach(
                engine,
                VMRegister::R9,
                Bound::Register(VMRegister::R8),
                1,
                |engine| {
                    let mut inner = Vec::<Box<dyn Encode>>::new();

                    inner.extend(load_register(VMRegister::Vp0));
                    inner.extend(load_memory(
                        VMRegister::Rdx,
                        VMRegister::R9,
                        1,
                        0,
                        VMSegment::None,
                        VMWidth::Lower8,
                    ));
                    inner.extend(xor(None, None));
                    inner.extend(register_lcg(engine, None));
                    inner.extend(store_register(VMRegister::Vp0));

                    inner
                },
            ));

            outer
        },
    ));

    instructions
}
