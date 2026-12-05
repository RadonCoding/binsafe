use crate::{
    runtime::Runtime,
    vm::{
        bytecode::{VMRegister, VMWidth},
        handlers::semantic::{self, builder, Program},
    },
};

pub fn operation() -> Program {
    builder::build(|b| {
        b.write_register(
            VMRegister::NBranch,
            b.memory(
                b.register(VMRegister::Rsp, VMWidth::Lower64),
                VMWidth::Lower64,
            ),
            VMWidth::Lower64,
        );
        b.write_register(
            VMRegister::Rsp,
            b.add(
                b.register(VMRegister::Rsp, VMWidth::Lower64),
                b.add(
                    b.constant(8, VMWidth::Lower64),
                    b.input(0, VMWidth::Lower64),
                    VMWidth::Lower64,
                ),
                VMWidth::Lower64,
            ),
            VMWidth::Lower64,
        );
    })
}

pub fn build(rt: &mut Runtime) {
    semantic::compiler::compile(rt, &operation());
}
