use crate::{
    runtime::Runtime,
    vm::{
        bytecode::VMWidth,
        handlers::semantic::{self, builder, Program},
    },
};

pub fn operation() -> Program {
    builder::build(|b| {
        b.widths(
            &[
                VMWidth::Lower64,
                VMWidth::Lower32,
                VMWidth::Lower16,
                VMWidth::Higher8,
                VMWidth::Lower8,
                VMWidth::SLower64,
                VMWidth::SLower32,
                VMWidth::SLower16,
                VMWidth::SLower8,
            ],
            |width| {
                b.outputs(vec![b.read_register(b.read(VMWidth::Lower8), width)], width);
            },
        );
    })
}

pub(crate) fn build(rt: &mut Runtime) {
    semantic::compiler::compile(rt, &operation());
}
