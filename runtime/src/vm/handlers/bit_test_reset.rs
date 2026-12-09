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
                let base = b.input(0, width);
                let offset = b.input(1, width);

                b.outputs(
                    vec![b.bit_and(
                        base,
                        b.bit_not(
                            b.bit_shl(
                                b.constant(1),
                                b.bit_and(offset, b.sign_bit(width), width),
                                width,
                            ),
                            width,
                        ),
                        width,
                    )],
                    width,
                );

                b.flags_always(vec![(
                    Flag::Carry,
                    b.bit_set(base, b.bit_and(offset, b.sign_bit(width), width), width),
                )]);
            },
        );
    })
}

pub(crate) fn build(rt: &mut Runtime) {
    semantic::compiler::compile(rt, &operation());
}
