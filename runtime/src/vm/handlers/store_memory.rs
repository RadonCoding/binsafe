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
                VMWidth::Lower128,
                VMWidth::Lower256,
            ],
            |width| {
                b.write_memory(b.input(1, VMWidth::Lower64), b.input(0, width), width);
            },
        );
    })
}

pub(crate) fn build(rt: &mut Runtime) {
    semantic::compiler::compile(rt, &operation());
}
