use crate::{
    runtime::Runtime,
    vm::{
        bytecode::VMWidth,
        handlers::semantic::{self, builder, Program},
    },
};

pub fn operation() -> Program {
    builder::build(|b| {
        b.widths(&[VMWidth::Lower64, VMWidth::Lower32], |width| {
            let value = b.input(0, width);

            let output = b.variable();
            b.set(
                output,
                b.bit_and(
                    b.bit_shr(value, b.sub(b.bit_size(width), b.constant(8), width), width),
                    b.constant(0xFF),
                    width,
                ),
            );

            for (bits, mask) in [(24, 0xFF00), (40, 0xFF_0000), (56, 0xFF_000000)] {
                b.set(
                    output,
                    b.bit_or(
                        b.get(output),
                        b.bit_and(
                            b.bit_shr(
                                value,
                                b.sub(b.bit_size(width), b.constant(bits), width),
                                width,
                            ),
                            b.constant(mask),
                            width,
                        ),
                        width,
                    ),
                );
            }

            for (bits, lane) in [(56, 3), (40, 2), (24, 1), (8, 0)] {
                b.set(
                    output,
                    b.bit_or(
                        b.get(output),
                        b.bit_and(
                            b.bit_shl(
                                value,
                                b.sub(b.bit_size(width), b.constant(bits), width),
                                width,
                            ),
                            b.byte_mask(lane, width),
                            width,
                        ),
                        width,
                    ),
                );
            }

            b.outputs(vec![b.get(output)], width);
        });
    })
}

pub(crate) fn build(rt: &mut Runtime) {
    semantic::compiler::compile(rt, &operation());
}
