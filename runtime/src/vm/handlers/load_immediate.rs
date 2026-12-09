use crate::{
    runtime::Runtime,
    vm::{
        bytecode::VMWidth,
        handlers::semantic::{self, builder, Program},
    },
};

const WIDTHS: [VMWidth; 8] = [
    VMWidth::Lower64,
    VMWidth::Lower32,
    VMWidth::Lower16,
    VMWidth::Lower8,
    VMWidth::SLower64,
    VMWidth::SLower32,
    VMWidth::SLower16,
    VMWidth::SLower8,
];

pub fn operation(rt: &mut Runtime) -> Program {
    let keys = WIDTHS.map(|width| rt.mapper.index(width) as u64);

    let mapper = &mut rt.mapper;

    builder::build(|b| {
        b.outputs(
            vec![b.select(b.read(VMWidth::Lower8), |s| {
                for (width, key) in WIDTHS.into_iter().zip(keys) {
                    s.on(vec![key], |b| b.immediate(mapper, width));
                }
            })],
            VMWidth::Lower64,
        );
    })
}

pub(crate) fn build(rt: &mut Runtime) {
    let operation = operation(rt);
    semantic::compiler::compile(rt, &operation);
}
