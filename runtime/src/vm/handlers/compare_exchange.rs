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
                let accumulator = b.input(0, width);

                let actual =
                    b.compare_exchange(accumulator, b.input(1, width), b.input(2, width), width);

                let difference = b.sub(accumulator, actual, width);

                let zero = b.equal(difference, b.constant(0, width), width);
                let sign = b.bit_set(difference, b.sign_bit(width), width);
                let borrowed = b.less_than(accumulator, actual, width);
                let overflow = b.bit_set(
                    b.bit_and(
                        b.bit_xor(accumulator, actual, width),
                        b.bit_xor(accumulator, difference, width),
                        width,
                    ),
                    b.sign_bit(width),
                    width,
                );
                let parity = b.parity(difference, width);
                let auxiliary = b.bit_set(
                    b.bit_xor(b.bit_xor(accumulator, actual, width), difference, width),
                    b.constant(4, width),
                    width,
                );

                b.flags_always(vec![
                    (Flag::Zero, zero),
                    (Flag::Sign, sign),
                    (Flag::Carry, borrowed),
                    (Flag::Overflow, overflow),
                    (Flag::Parity, parity),
                    (Flag::Auxiliary, auxiliary),
                ]);

                b.outputs(vec![actual], width);
            },
        );
    })
}

pub fn build(rt: &mut Runtime) {
    semantic::compiler::compile(rt, &operation());
}
