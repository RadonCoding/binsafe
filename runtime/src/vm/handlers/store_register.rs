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
            ],
            |width| {
                b.write_operand(b.input(0, width), width);
            },
        );
    })
}

pub fn build(rt: &mut Runtime) {
    semantic::compiler::compile(rt, &operation());
}
