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
                VMWidth::Lower128,
                VMWidth::Lower256,
            ],
            |width| {
                b.store_extend(b.input(0, width), width);
            },
        );
    })
}

pub(crate) fn build(rt: &mut Runtime) {
    semantic::compiler::compile(rt, &operation());
}
