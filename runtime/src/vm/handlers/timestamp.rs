use crate::{
    runtime::Runtime,
    vm::{
        bytecode::VMWidth,
        handlers::semantic::{self, builder, Program},
    },
};

pub fn operation() -> Program {
    builder::build(|b| {
        let (low, high) = b.timestamp();

        b.outputs(vec![low, high], VMWidth::Lower64);
    })
}

pub(crate) fn build(rt: &mut Runtime) {
    semantic::compiler::compile(rt, &operation());
}
