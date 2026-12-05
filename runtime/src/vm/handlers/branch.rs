use crate::{
    mapper::Mappable,
    runtime::Runtime,
    vm::{
        bytecode::{VMLogic, VMRegister, VMTest, VMWidth},
        handlers::semantic::{
            self,
            builder::{self, Builder, Value},
            Program,
        },
    },
};

fn keys<T: Mappable>(rt: &mut Runtime, variants: &[T]) -> Vec<u64> {
    variants
        .iter()
        .map(|variant| rt.mapper.index(*variant) as u64)
        .collect()
}

pub fn build(rt: &mut Runtime) {
    let operation = operation(rt);
    semantic::compiler::compile(rt, &operation);
}

pub fn operation(rt: &mut Runtime) -> Program {
    let all = keys(rt, &[VMLogic::JAND, VMLogic::CAND, VMLogic::SAND]);
    let any = keys(rt, &[VMLogic::JOR, VMLogic::COR, VMLogic::SOR]);
    let parity = keys(rt, &[VMLogic::JXOR, VMLogic::CXOR, VMLogic::SXOR]);

    let jump = keys(rt, &[VMLogic::JAND, VMLogic::JOR, VMLogic::JXOR]);
    let call = keys(rt, &[VMLogic::CAND, VMLogic::COR, VMLogic::CXOR]);
    let skip = keys(rt, &[VMLogic::SAND, VMLogic::SOR, VMLogic::SXOR]);

    let compare = keys(rt, &[VMTest::CMP]);
    let equal = keys(rt, &[VMTest::EQ]);
    let unequal = keys(rt, &[VMTest::NEQ]);

    builder::build(|b| {
        let logic = b.read(VMWidth::Lower8);
        let accumulator = b.variable();

        b.dispatch(logic, |s| {
            s.on(all.clone(), |b| {
                b.set(accumulator, b.constant(1, VMWidth::Lower64))
            });
            s.on([any.clone(), parity.clone()].concat(), |b| {
                b.set(accumulator, b.constant(0, VMWidth::Lower64))
            });
        });

        b.repeat(|b| {
            let test = b.read(VMWidth::Lower8);
            let lhs = b.read(VMWidth::Lower8);
            let lhs = b.decrypt(lhs);
            let rhs = b.read(VMWidth::Lower8);
            let rhs = b.decrypt(rhs);

            let condition = b.select(test, |s| {
                s.on(compare, |b| {
                    b.equal(b.flag_set(lhs, VMWidth::Lower64), rhs, VMWidth::Lower64)
                });
                s.on(equal, |b| {
                    b.equal(
                        b.flag_set(lhs, VMWidth::Lower64),
                        b.flag_set(rhs, VMWidth::Lower64),
                        VMWidth::Lower64,
                    )
                });
                s.on(unequal, |b| {
                    b.unequal(
                        b.flag_set(lhs, VMWidth::Lower64),
                        b.flag_set(rhs, VMWidth::Lower64),
                        VMWidth::Lower64,
                    )
                });
            });

            let fold = |b: &Builder, folded: Value| b.set(accumulator, folded);

            b.dispatch(logic, |s| {
                s.on(all.clone(), |b| {
                    fold(
                        b,
                        b.bit_and(b.get(accumulator), condition, VMWidth::Lower64),
                    )
                });
                s.on(any.clone(), |b| {
                    fold(b, b.bit_or(b.get(accumulator), condition, VMWidth::Lower64))
                });
                s.on(parity.clone(), |b| {
                    fold(
                        b,
                        b.bit_xor(b.get(accumulator), condition, VMWidth::Lower64),
                    )
                });
            });
        });

        b.when(b.get(accumulator), |b| {
            b.dispatch(logic, |s| {
                s.on(jump, |b| {
                    b.write_register(
                        VMRegister::NBranch,
                        b.input(0, VMWidth::Lower64),
                        VMWidth::Lower64,
                    )
                });
                s.on(call, |b| {
                    b.write_register(
                        VMRegister::NBranch,
                        b.input(0, VMWidth::Lower64),
                        VMWidth::Lower64,
                    );
                    b.push(b.register(VMRegister::NExit, VMWidth::Lower64));
                });
                s.on(skip, |b| b.advance(b.input(0, VMWidth::Lower64)));
            });
        });
    })
}
