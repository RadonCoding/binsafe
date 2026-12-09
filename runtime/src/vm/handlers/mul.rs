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
            &[
                VMWidth::Lower64,
                VMWidth::Lower32,
                VMWidth::Lower16,
                VMWidth::Lower8,
                VMWidth::SLower64,
                VMWidth::SLower32,
                VMWidth::SLower16,
                VMWidth::SLower8,
            ],
            |width| {
                let (low, high) = b.mul_wide(b.input(0, width), b.input(1, width), width);

                b.outputs(vec![high, low], width);

                let overflowed = b.greater_than(high, b.constant(0), width);

                b.flags_always(vec![
                    (Flag::Carry, overflowed),
                    (Flag::Overflow, overflowed),
                ]);
            },
        );
    })
}

pub(crate) fn build(rt: &mut Runtime) {
    semantic::compiler::compile(rt, &operation());
}
