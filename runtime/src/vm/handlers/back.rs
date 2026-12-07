use crate::{
    runtime::Runtime,
    vm::{
        bytecode::{VMRegister, VMWidth},
        handlers::semantic::{self, builder, Program},
    },
};

pub fn operation(rt: &mut Runtime) -> Program {
    let mapper = &mut rt.mapper;

    builder::build(|b| {
        b.write_register(
            b.constant(mapper.index(VMRegister::NBranch) as u64, VMWidth::Lower64),
            b.memory(
                b.register(mapper, VMRegister::Rsp, VMWidth::Lower64),
                VMWidth::Lower64,
            ),
            VMWidth::Lower64,
        );
        b.write_register(
            b.constant(mapper.index(VMRegister::Rsp) as u64, VMWidth::Lower64),
            b.add(
                b.register(mapper, VMRegister::Rsp, VMWidth::Lower64),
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
    let operation = operation(rt);
    semantic::compiler::compile(rt, &operation);
}
