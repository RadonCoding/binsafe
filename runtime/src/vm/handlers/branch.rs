use crate::{
    mapper::{Mappable, Mapper},
    runtime::Runtime,
    vm::{
        bytecode::{VMAction, VMExpression, VMRegister, VMWidth},
        encoders::branch::VARIABLES,
        handlers::semantic::{
            self,
            builder::{self, Builder, Value, Variable},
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

fn binary(
    b: &Builder,
    mapper: &mut Mapper,
    variables: &[Variable],
    dst: Value,
    op: fn(&Builder, Value, Value, VMWidth) -> Value,
) {
    let a = b.immediate(mapper, VMWidth::Lower8);
    let c = b.immediate(mapper, VMWidth::Lower8);
    let value = op(
        b,
        read_variable(b, variables, a),
        read_variable(b, variables, c),
        VMWidth::Lower64,
    );
    write_variable(b, variables, dst, value);
}

fn read_variable(b: &Builder, variables: &[Variable], index: Value) -> Value {
    b.select(index, |s| {
        for (slot, &variable) in variables.iter().enumerate() {
            s.on(vec![slot as u64], move |b| b.get(variable));
        }
    })
}

fn write_variable(b: &Builder, variables: &[Variable], index: Value, value: Value) {
    b.dispatch(index, |s| {
        for (slot, &variable) in variables.iter().enumerate() {
            s.on(vec![slot as u64], move |b| b.set(variable, value));
        }
    });
}

pub fn build(rt: &mut Runtime) {
    let operation = operation(rt);
    semantic::compiler::compile(rt, &operation);
}

pub fn operation(rt: &mut Runtime) -> Program {
    let jump = keys(rt, &[VMAction::Jump]);
    let call = keys(rt, &[VMAction::Call]);
    let skip = keys(rt, &[VMAction::Skip]);

    let flag = keys(rt, &[VMExpression::Flag]);
    let register = keys(rt, &[VMExpression::Register]);
    let immediate = keys(rt, &[VMExpression::Immediate]);
    let inv = keys(rt, &[VMExpression::Inv]);
    let not = keys(rt, &[VMExpression::Not]);
    let and = keys(rt, &[VMExpression::And]);
    let or = keys(rt, &[VMExpression::Or]);
    let xor = keys(rt, &[VMExpression::Xor]);
    let add = keys(rt, &[VMExpression::Add]);
    let sub = keys(rt, &[VMExpression::Sub]);
    let mul = keys(rt, &[VMExpression::Mul]);
    let shl = keys(rt, &[VMExpression::Shl]);
    let shr = keys(rt, &[VMExpression::Shr]);

    let mapper = &mut rt.mapper;

    builder::build(|b| {
        let action = b.read(VMWidth::Lower8);

        let variables = (0..VARIABLES)
            .map(|_| b.variable())
            .collect::<Vec<Variable>>();

        b.repeat(|b| {
            let op = b.read(VMWidth::Lower8);
            let dst = b.immediate(mapper, VMWidth::Lower8);

            b.dispatch(op, |s| {
                s.on(flag.clone(), |b| {
                    let a = b.immediate(mapper, VMWidth::Lower8);
                    let flags = b.register(mapper, VMRegister::Flags, VMWidth::Lower64);
                    let value = b.bit_set(flags, a, VMWidth::Lower64);
                    write_variable(b, &variables, dst, value);
                });
                s.on(register.clone(), |b| {
                    let a = b.immediate(mapper, VMWidth::Lower8);
                    let value = b.read_register(a, VMWidth::Lower64);
                    write_variable(b, &variables, dst, value);
                });
                s.on(immediate.clone(), |b| {
                    let value = b.immediate(mapper, VMWidth::Lower64);
                    write_variable(b, &variables, dst, value);
                });
                s.on(inv.clone(), |b| {
                    let a = b.immediate(mapper, VMWidth::Lower8);
                    let value = b.bit_not(read_variable(b, &variables, a), VMWidth::Lower64);
                    write_variable(b, &variables, dst, value);
                });
                s.on(not.clone(), |b| {
                    let a = b.immediate(mapper, VMWidth::Lower8);
                    let one = b.constant(1, VMWidth::Lower64);
                    let value = b.bit_xor(read_variable(b, &variables, a), one, VMWidth::Lower64);
                    write_variable(b, &variables, dst, value);
                });
                s.on(and.clone(), |b| {
                    binary(b, mapper, &variables, dst, Builder::bit_and)
                });
                s.on(or.clone(), |b| {
                    binary(b, mapper, &variables, dst, Builder::bit_or)
                });
                s.on(xor.clone(), |b| {
                    binary(b, mapper, &variables, dst, Builder::bit_xor)
                });
                s.on(add.clone(), |b| {
                    binary(b, mapper, &variables, dst, Builder::add)
                });
                s.on(sub.clone(), |b| {
                    binary(b, mapper, &variables, dst, Builder::sub)
                });
                s.on(mul.clone(), |b| {
                    binary(b, mapper, &variables, dst, Builder::mul)
                });
                s.on(shl.clone(), |b| {
                    binary(b, mapper, &variables, dst, Builder::bit_shl)
                });
                s.on(shr.clone(), |b| {
                    binary(b, mapper, &variables, dst, Builder::bit_shr)
                });
            });
        });

        let result = b.get(variables[0]);

        b.when(result, |b| {
            b.dispatch(action, |s| {
                s.on(jump, |b| {
                    b.write_register(
                        b.constant(mapper.index(VMRegister::NBranch) as u64, VMWidth::Lower64),
                        b.input(0, VMWidth::Lower64),
                        VMWidth::Lower64,
                    )
                });
                s.on(call, |b| {
                    b.write_register(
                        b.constant(mapper.index(VMRegister::NBranch) as u64, VMWidth::Lower64),
                        b.input(0, VMWidth::Lower64),
                        VMWidth::Lower64,
                    );
                    let exit = b.register(mapper, VMRegister::NExit, VMWidth::Lower64);
                    b.push(mapper, exit);
                });
                s.on(skip, |b| b.advance(b.input(0, VMWidth::Lower64)));
            });
        });
    })
}
