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

                let output = b.bind(b.bit_ror(value, amount, width));

                b.outputs(vec![output], width);
                let rotated = b.bit_and(
                    amount,
                    b.bit_or(b.sign_bit(width), b.constant(0x1f, width), width),
                    width,
                );

                let carry = b.bit_set(output, b.sign_bit(width), width);
                let overflow = b.greater_than(
                    b.bit_xor(
                        b.bit_shr(output, b.sign_bit(width), width),
                        b.bit_and(
                            b.bit_shr(
                                output,
                                b.sub(b.sign_bit(width), b.constant(1, width), width),
                                width,
                            ),
                            b.constant(1, width),
                            width,
                        ),
                        width,
                    ),
                    b.constant(0, width),
                    width,
                );

                b.flags_when(
                    rotated,
                    vec![(Flag::Carry, carry), (Flag::Overflow, overflow)],
                );
            },
        );
    })
}

pub fn build(rt: &mut Runtime) {
    semantic::compiler::compile(rt, &operation());
}
