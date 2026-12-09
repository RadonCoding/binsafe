use crate::{
    runtime::Runtime,
    vm::{
        bytecode::VMWidth,
        handlers::semantic::{self, builder, Program},
    },
};

pub(crate) fn build(rt: &mut Runtime) {
    let operation = operation(rt);
    semantic::compiler::compile(rt, &operation);
}

pub fn operation(rt: &mut Runtime) -> Program {
    builder::build(move |b| {
        b.calls(b.read(VMWidth::Lower64), rt.compound_labels.clone());
    })
}
