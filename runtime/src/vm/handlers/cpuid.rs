use crate::{
    runtime::Runtime,
    vm::{
        bytecode::VMWidth,
        handlers::semantic::{self, builder, Program},
    },
};

pub fn operation() -> Program {
    builder::build(|b| {
        let (eax, ebx, ecx, edx) =
            b.cpuid(b.input(0, VMWidth::Lower64), b.input(1, VMWidth::Lower64));

        b.outputs(vec![eax, ebx, ecx, edx], VMWidth::Lower64);
    })
}

pub(crate) fn build(rt: &mut Runtime) {
    semantic::compiler::compile(rt, &operation());
}
