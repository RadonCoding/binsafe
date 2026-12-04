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
                let (sum, previous) = b.exchange_add(b.input(0, width), b.input(1, width), width);

                let input = b.input(0, width);

                let zero = b.equal(sum, b.constant(0, width), width);
                let sign = b.bit_set(sum, b.sign_bit(width), width);
                let carried = b.less_than(sum, input, width);
                let overflow = b.bit_set(
                    b.bit_and(
                        b.bit_xor(input, sum, width),
                        b.bit_xor(previous, sum, width),
                        width,
                    ),
                    b.sign_bit(width),
                    width,
                );
                let parity = b.parity(sum, width);
                let auxiliary = b.bit_set(
                    b.bit_xor(b.bit_xor(input, previous, width), sum, width),
                    b.constant(4, width),
                    width,
                );

                b.flags_always(vec![
                    (Flag::Zero, zero),
                    (Flag::Sign, sign),
                    (Flag::Carry, carried),
                    (Flag::Overflow, overflow),
                    (Flag::Parity, parity),
                    (Flag::Auxiliary, auxiliary),
                ]);

                b.outputs(vec![previous], width);
            },
        );
    })
}

pub fn build(rt: &mut Runtime) {
    semantic::compiler::compile(rt, &operation());
}
