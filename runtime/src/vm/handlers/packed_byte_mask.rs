use crate::{
    runtime::Runtime,
    vm::{
        bytecode::VMWidth,
        handlers::semantic::{self, builder, Program},
    },
};

pub fn operation() -> Program {
    builder::build(|b| {
        b.widths(&[VMWidth::Lower128, VMWidth::Lower256], |width| {
            b.outputs(
                vec![b.packed_byte_mask(b.input(0, width), width)],
                VMWidth::Lower64,
            );
        });
    })
}

pub(crate) fn build(rt: &mut Runtime) {
    semantic::compiler::compile(rt, &operation());
}
