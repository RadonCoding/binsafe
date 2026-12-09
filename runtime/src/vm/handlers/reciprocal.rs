use crate::{
    runtime::Runtime,
    vm::{
        bytecode::VMWidth,
        handlers::semantic::{self, builder, Program},
    },
};

pub fn operation() -> Program {
    builder::build(|b| {
        let result = b.reciprocal(b.input(0, VMWidth::Lower64), VMWidth::Lower64);

        b.outputs(vec![result], VMWidth::Lower64);
    })
}

pub(crate) fn build(rt: &mut Runtime) {
    semantic::compiler::compile(rt, &operation());
}
