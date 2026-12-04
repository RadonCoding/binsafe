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
            ],
            |width| {
                let output = b.bind(b.bit_and(b.input(0, width), b.input(1, width), width));

                b.outputs(vec![output], width);

                let cleared = b.constant(0, width);
                let sign = b.bit_set(output, b.sign_bit(width), width);
                let zero = b.equal(output, b.constant(0, width), width);
                let parity = b.parity(output, width);

                b.flags_always(vec![
                    (Flag::Carry, cleared),
                    (Flag::Overflow, cleared),
                    (Flag::Sign, sign),
                    (Flag::Zero, zero),
                    (Flag::Parity, parity),
                ]);
            },
        );
    })
}

pub fn build(rt: &mut Runtime) {
    semantic::compiler::compile(rt, &operation());
}
