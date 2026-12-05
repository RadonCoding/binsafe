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
                let lhs = b.input(0, width);
                let rhs = b.input(1, width);

                let subtrahend = b.sub(
                    b.sub(rhs, b.bit_not(b.flag(Flag::Carry), width), width),
                    b.constant(1, width),
                    width,
                );

                let output = b.bind(b.sub(lhs, subtrahend, width));

                b.outputs(vec![output], width);

                let zero = b.equal(output, b.constant(0, width), width);
                let sign = b.bit_set(output, b.sign_bit(width), width);
                let carry = b.bit_set(
                    b.bit_or(
                        b.bit_and(b.bit_not(lhs, width), rhs, width),
                        b.bit_and(b.bit_not(b.bit_xor(lhs, rhs, width), width), output, width),
                        width,
                    ),
                    b.sign_bit(width),
                    width,
                );
                let overflow = b.bit_set(
                    b.bit_and(
                        b.bit_xor(lhs, rhs, width),
                        b.bit_xor(lhs, output, width),
                        width,
                    ),
                    b.sign_bit(width),
                    width,
                );
                let parity = b.parity(output, width);
                let auxiliary = b.bit_set(
                    b.bit_xor(b.bit_xor(lhs, rhs, width), output, width),
                    b.constant(4, width),
                    width,
                );

                b.flags_always(vec![
                    (Flag::Zero, zero),
                    (Flag::Sign, sign),
                    (Flag::Carry, carry),
                    (Flag::Overflow, overflow),
                    (Flag::Parity, parity),
                    (Flag::Auxiliary, auxiliary),
                ]);
            },
        );
    })
}

pub fn build(rt: &mut Runtime) {
    semantic::compiler::compile(rt, &operation());
}
