use crate::{
    runtime::Runtime,
    vm::{
        bytecode::VMWidth,
        handlers::semantic::{self, builder, Program},
    },
};

pub fn operation() -> Program {
    builder::build(|b| {
        b.widths(&[VMWidth::Lower128], |width| {
            b.outputs(
                vec![b.insert(b.input(0, width), b.input(1, VMWidth::Lower16), width)],
                width,
            );
        });
    })
}

pub(crate) fn build(rt: &mut Runtime) {
    semantic::compiler::compile(rt, &operation());
}
