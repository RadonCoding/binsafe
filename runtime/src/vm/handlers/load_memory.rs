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
                VMWidth::Lower128,
                VMWidth::Lower256,
            ],
            |width| {
                b.outputs(
                    vec![b.load_memory(b.input(0, VMWidth::Lower64), width)],
                    width,
                );
            },
        );
    })
}

pub fn build(rt: &mut Runtime) {
    semantic::compiler::compile(rt, &operation());
}
