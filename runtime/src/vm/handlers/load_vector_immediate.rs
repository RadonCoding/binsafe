use crate::{
    runtime::Runtime,
    vm::{
        bytecode::VMWidth,
        handlers::semantic::{self, builder, Program, Value},
    },
};

pub fn operation(rt: &mut Runtime) -> Program {
    let mapper = &mut rt.mapper;

    builder::build(|b| {
        b.widths(&[VMWidth::Lower128, VMWidth::Lower256], |width| {
            let lanes = width.size() / 8;

            let values = (0..lanes)
                .map(|_| b.immediate(mapper, VMWidth::Lower64))
                .collect::<Vec<Value>>();

            b.outputs(vec![b.compose(values, width)], width);
        });
    })
}

pub(crate) fn build(rt: &mut Runtime) {
    let operation = operation(rt);
    semantic::compiler::compile(rt, &operation);
}
