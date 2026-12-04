use crate::{
    runtime::Runtime,
    vm::{
        bytecode::{VMReg, VMWidth},
        handlers::semantic::{self, builder, Program},
    },
};

pub fn operation() -> Program {
    builder::build(|b| {
        let output = b.bind(b.memory(b.register(VMReg::Rsp, VMWidth::Lower64), VMWidth::Lower64));

        b.outputs(vec![output], VMWidth::Lower64);

        b.write_register(
            VMReg::Rsp,
            b.add(
                b.register(VMReg::Rsp, VMWidth::Lower64),
                b.constant(8, VMWidth::Lower64),
                VMWidth::Lower64,
            ),
            VMWidth::Lower64,
        );
    })
}

pub fn build(rt: &mut Runtime) {
    semantic::compiler::compile(rt, &operation());
}
