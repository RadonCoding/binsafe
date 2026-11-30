use crate::{
    runtime::Runtime,
    vm::handlers::semantic::{self, builder, Operation},
};

pub fn operation() -> Operation {
    builder::build(|b| {
        let result = b.reciprocal(b.input(0));

        b.outputs(vec![result]);
    })
}

pub fn build(rt: &mut Runtime) {
    semantic::compiler::compile(rt, &operation());
}
