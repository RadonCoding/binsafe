use crate::{
    runtime::Runtime,
    vm::{
        bytecode::VMWidth,
        handlers::semantic::{self, builder, Program},
    },
};

pub fn operation(rt: &mut Runtime) -> Program {
    let mapper = &mut rt.mapper;

    builder::build(|b| {
        b.push(mapper, b.input(0, VMWidth::Lower64));
    })
}

pub(crate) fn build(rt: &mut Runtime) {
    let operation = operation(rt);
    semantic::compiler::compile(rt, &operation);
}
