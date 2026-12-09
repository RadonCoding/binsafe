use crate::{
    runtime::Runtime,
    vm::{
        bytecode::{Flag, VMWidth},
        handlers::semantic::{self, builder, Program},
    },
};

pub fn operation() -> Program {
    builder::build(|b| {
        b.widths(
            &[VMWidth::Lower64, VMWidth::Lower32, VMWidth::Lower16],
            |width| {
                b.outputs(
                    vec![b.bsr(b.input(0, width), b.input(1, width), width)],
                    width,
                );

                b.flags_always(vec![(
                    Flag::Zero,
                    b.equal(b.input(1, width), b.constant(0), width),
                )]);
            },
        );
    })
}

pub(crate) fn build(rt: &mut Runtime) {
    semantic::compiler::compile(rt, &operation());
}
