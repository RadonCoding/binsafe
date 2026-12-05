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
                let value = b.input(0, width);
                let amount = b.input(1, width);

                let output = b.bind(b.bit_sar(value, amount, width));

                b.outputs(vec![output], width);
                let count = b.bit_and(
                    amount,
                    b.bit_or(b.sign_bit(width), b.constant(0x1f, width), width),
                    width,
                );

                let carry = b.bit_set(
                    value,
                    b.sub(
                        b.sign_bit(width),
                        b.bit_and(
                            b.sub(b.bit_size(width), count, width),
                            b.bit_shr(
                                b.bit_not(b.constant(0, width), width),
                                b.sub(count, b.constant(1, width), width),
                                width,
                            ),
                            width,
                        ),
                        width,
                    ),
                    width,
                );
                let overflow = b.constant(0, width);
                let sign = b.bit_set(output, b.sign_bit(width), width);
                let zero = b.equal(output, b.constant(0, width), width);
                let parity = b.parity(output, width);

                b.flags_when(
                    count,
                    vec![
                        (Flag::Carry, carry),
                        (Flag::Overflow, overflow),
                        (Flag::Sign, sign),
                        (Flag::Zero, zero),
                        (Flag::Parity, parity),
                    ],
                );
            },
        );
    })
}

pub fn build(rt: &mut Runtime) {
    semantic::compiler::compile(rt, &operation());
}
