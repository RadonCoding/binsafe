use crate::{
    runtime::Runtime,
    vm::{
        bytecode::{VMSegment, VMWidth},
        handlers::semantic::{self, builder, Program},
    },
};

pub fn operation(rt: &mut Runtime) -> Program {
    let none = vec![rt.mapper.index(VMSegment::None) as u64];
    let gs = vec![rt.mapper.index(VMSegment::Gs) as u64];

    let mapper = &mut rt.mapper;

    builder::build(|b| {
        let base = b.read_register(b.read(VMWidth::Lower8), VMWidth::Lower64);
        let index = b.read_register(b.read(VMWidth::Lower8), VMWidth::Lower64);
        let scale = b.read(VMWidth::Lower8);
        let displacement = b.immediate(mapper, VMWidth::SLower32);

        let selector = b.read(VMWidth::Lower8);
        let segment = b.select(selector, |s| {
            s.on(none, |b| b.constant(0, VMWidth::Lower64));
            s.on(gs, |b| b.segment());
        });

        let output = b.add(
            b.add(
                b.add(
                    base,
                    b.mul(index, scale, VMWidth::Lower64),
                    VMWidth::Lower64,
                ),
                displacement,
                VMWidth::Lower64,
            ),
            segment,
            VMWidth::Lower64,
        );

        b.outputs(vec![output], VMWidth::Lower64);
    })
}

pub fn build(rt: &mut Runtime) {
    let operation = operation(rt);
    semantic::compiler::compile(rt, &operation);
}
