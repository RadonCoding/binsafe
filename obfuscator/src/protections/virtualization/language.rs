use crate::engine::Engine;
use runtime::runtime::{DataDef, FnDef, ImportDef};
use runtime::vm::bytecode::{Flag, VMCondition, VMLogic, VMMem, VMReg, VMSeg, VMWidth};
use runtime::vm::encoders::add::Add;
use runtime::vm::encoders::and::And;
use runtime::vm::encoders::block::{Block, Jump, Target};
use runtime::vm::encoders::branch::Branch;
use runtime::vm::encoders::cpuid::Cpuid;
use runtime::vm::encoders::discard::Discard;
use runtime::vm::encoders::label::Label;
use runtime::vm::encoders::load_address::LoadAddress;
use runtime::vm::encoders::load_immediate::LoadImmediate;
use runtime::vm::encoders::load_memory::LoadMemory;
use runtime::vm::encoders::load_register::LoadRegister;
use runtime::vm::encoders::mul::Mul;
use runtime::vm::encoders::or::Or;
use runtime::vm::encoders::pop::Pop;
use runtime::vm::encoders::push::Push;
use runtime::vm::encoders::reciprocal::Reciprocal;
use runtime::vm::encoders::shl::Shl;
use runtime::vm::encoders::shr::Shr;
use runtime::vm::encoders::store_memory::StoreMemory;
use runtime::vm::encoders::store_register::StoreRegister;
use runtime::vm::encoders::sub::Sub;
use runtime::vm::encoders::timestamp::Timestamp;
use runtime::vm::encoders::xor::Xor;
use runtime::vm::encoders::Encode;

pub enum Bound {
    Immediate(usize),
    Register(VMReg),
}

pub fn immediate(value: u64) -> Vec<Box<dyn Encode>> {
    vec![Box::new(LoadImmediate {
        width: VMWidth::Lower64,
        source: value.to_le_bytes().to_vec(),
    })]
}

pub fn skip<F: FnOnce(&mut Engine) -> Vec<Box<dyn Encode>>>(
    engine: &mut Engine,
    register: VMReg,
    condition: VMCondition,
    body: F,
) -> Vec<Box<dyn Encode>> {
    let body = body(engine);
    let mut instructions = Vec::<Box<dyn Encode>>::new();
    instructions.push(Box::new(LoadRegister {
        width: VMWidth::Lower64,
        source: register,
    }));
    instructions.push(Box::new(LoadRegister {
        width: VMWidth::Lower64,
        source: register,
    }));
    instructions.push(Box::new(And {
        width: VMWidth::Lower64,
    }));
    instructions.push(Box::new(Discard::new()));
    instructions.push(Box::new(Block::skip(VMLogic::SAND, vec![condition], body)));
    instructions
}

pub fn foreach<F: FnOnce(&mut Engine) -> Vec<Box<dyn Encode>>>(
    engine: &mut Engine,
    counter: VMReg,
    bound: Bound,
    step: u64,
    body: F,
) -> Vec<Box<dyn Encode>> {
    let mut operations = Vec::<Box<dyn Encode>>::new();

    let mut jumps = Vec::new();

    operations.extend(set_register(counter, 0));

    let destination = Label::destination();

    operations.push(Box::new(destination));

    operations.extend(body(engine));
    operations.extend(increment(counter, step));
    operations.extend(load_register(counter));

    match bound {
        Bound::Immediate(value) => {
            operations.push(Box::new(LoadImmediate {
                width: VMWidth::Lower64,
                source: (value as u64).to_le_bytes().to_vec(),
            }));
        }
        Bound::Register(reg) => {
            operations.push(Box::new(LoadRegister {
                width: VMWidth::Lower64,
                source: reg,
            }));
        }
    }

    operations.push(Box::new(Sub {
        width: VMWidth::Lower64,
    }));
    operations.push(Box::new(Discard::new()));

    let source = Label::source();

    operations.push(Box::new(source));
    operations.push(Box::new(LoadImmediate {
        width: VMWidth::SLower16,
        source: vec![0, 0],
    }));
    operations.push(Box::new(Branch {
        logic: VMLogic::SAND,
        conditions: vec![VMCondition::cmp(&mut engine.rt.mapper, Flag::Carry, 1)],
    }));

    jumps.push(Jump {
        source,
        destination: Target::Label(destination),
    });

    let block = Box::new(Block::new(operations, jumps));

    match bound {
        Bound::Register(register) => {
            let condition = VMCondition::cmp(&mut engine.rt.mapper, Flag::Zero, 1);
            skip(engine, register, condition, |_| {
                vec![block]
            })
        }
        Bound::Immediate(_) => vec![block],
    }
}

pub fn repeat<F: FnOnce(&mut Engine) -> Vec<Box<dyn Encode>>>(
    engine: &mut Engine,
    register: VMReg,
    condition: VMCondition,
    body: F,
) -> Vec<Box<dyn Encode>> {
    let destination = Label::destination();
    let source = Label::source();

    let mut operations = Vec::<Box<dyn Encode>>::new();

    operations.push(Box::new(destination));
    operations.extend(body(engine));

    operations.push(Box::new(LoadRegister {
        width: VMWidth::Lower64,
        source: register,
    }));
    operations.push(Box::new(LoadRegister {
        width: VMWidth::Lower64,
        source: register,
    }));
    operations.push(Box::new(And {
        width: VMWidth::Lower64,
    }));
    operations.push(Box::new(Discard::new()));

    operations.push(Box::new(source));
    operations.push(Box::new(LoadImmediate {
        width: VMWidth::SLower16,
        source: vec![0, 0],
    }));
    operations.push(Box::new(Branch {
        logic: VMLogic::SAND,
        conditions: vec![condition],
    }));

    vec![Box::new(Block::new(
        operations,
        vec![Jump {
            source,
            destination: Target::Label(destination),
        }],
    ))]
}

pub fn forever<F: FnOnce(&mut Engine) -> Vec<Box<dyn Encode>>>(
    engine: &mut Engine,
    body: F,
) -> Vec<Box<dyn Encode>> {
    let destination = Label::destination();
    let source = Label::source();

    let mut operations = Vec::<Box<dyn Encode>>::new();

    operations.push(Box::new(destination));
    operations.extend(body(engine));

    operations.extend(immediate(0));
    operations.extend(immediate(1));
    operations.extend(sub(None, None));
    operations.push(Box::new(Discard::new()));

    operations.push(Box::new(source));
    operations.push(Box::new(LoadImmediate {
        width: VMWidth::SLower16,
        source: vec![0, 0],
    }));
    operations.push(Box::new(Branch {
        logic: VMLogic::SAND,
        conditions: vec![VMCondition::cmp(&mut engine.rt.mapper, Flag::Carry, 1)],
    }));

    vec![Box::new(Block::new(
        operations,
        vec![Jump {
            source,
            destination: Target::Label(destination),
        }],
    ))]
}

pub fn compute_data(engine: &mut Engine, def: DataDef) -> Vec<Box<dyn Encode>> {
    let displacement = engine.rt.lookup(engine.rt.data_labels[&def]) as i32;
    compute_memory(VMReg::VImage, VMReg::None, 1, displacement, VMSeg::None)
}

pub fn load_data(engine: &mut Engine, def: DataDef, width: VMWidth) -> Vec<Box<dyn Encode>> {
    let displacement = engine.rt.lookup(engine.rt.data_labels[&def]) as i32;
    load_memory(
        VMReg::VImage,
        VMReg::None,
        1,
        displacement,
        VMSeg::None,
        width,
    )
}

pub fn load_data_at(
    engine: &mut Engine,
    def: DataDef,
    offset: i32,
    width: VMWidth,
) -> Vec<Box<dyn Encode>> {
    let displacement = engine.rt.lookup(engine.rt.data_labels[&def]) as i32 + offset;
    load_memory(
        VMReg::VImage,
        VMReg::None,
        1,
        displacement,
        VMSeg::None,
        width,
    )
}

pub fn store_data_at(engine: &mut Engine, def: DataDef, offset: i32) -> Vec<Box<dyn Encode>> {
    let displacement = engine.rt.lookup(engine.rt.data_labels[&def]) as i32 + offset;
    let mut instructions = Vec::<Box<dyn Encode>>::new();
    instructions.extend(compute_memory(
        VMReg::VImage,
        VMReg::None,
        1,
        displacement,
        VMSeg::None,
    ));
    instructions.push(Box::new(StoreMemory {
        width: VMWidth::Lower64,
    }));
    instructions
}

pub fn load_absolute(engine: &mut Engine, def: DataDef, register: VMReg) -> Vec<Box<dyn Encode>> {
    let mut operations = Vec::<Box<dyn Encode>>::new();

    operations.extend(compute_data(engine, def));
    operations.extend(store_register(register));

    operations.extend(load_register(register));
    operations.extend(load_memory(
        register,
        VMReg::None,
        1,
        0,
        VMSeg::None,
        VMWidth::SLower32,
    ));
    operations.extend(add(None, None));
    operations.extend(store_register(register));

    operations
}

pub fn timestamp() -> Vec<Box<dyn Encode>> {
    vec![
        Box::new(Timestamp::new()),
        Box::new(LoadImmediate {
            width: VMWidth::Lower64,
            source: 0x20u64.to_le_bytes().to_vec(),
        }),
        Box::new(Shl {
            width: VMWidth::Lower64,
        }),
        Box::new(Or {
            width: VMWidth::Lower64,
        }),
    ]
}

pub fn cpuid(leaf: u32, subleaf: u32) -> Vec<Box<dyn Encode>> {
    let mut instructions = Vec::<Box<dyn Encode>>::new();
    instructions.extend(immediate(leaf as u64));
    instructions.extend(immediate(subleaf as u64));
    instructions.push(Box::new(Cpuid::new()));
    instructions
}

pub fn reciprocal(value: u32) -> Vec<Box<dyn Encode>> {
    let mut instructions = Vec::<Box<dyn Encode>>::new();
    instructions.extend(immediate(value as u64));
    instructions.push(Box::new(Reciprocal::new()));
    instructions
}

pub fn set_register(register: VMReg, value: u64) -> Vec<Box<dyn Encode>> {
    vec![
        Box::new(LoadImmediate {
            width: VMWidth::Lower64,
            source: value.to_le_bytes().to_vec(),
        }),
        Box::new(StoreRegister {
            width: VMWidth::Lower64,
            destination: register,
        }),
    ]
}

pub fn increment(register: VMReg, amount: u64) -> Vec<Box<dyn Encode>> {
    vec![
        Box::new(LoadRegister {
            width: VMWidth::Lower64,
            source: register,
        }),
        Box::new(LoadImmediate {
            width: VMWidth::Lower64,
            source: amount.to_le_bytes().to_vec(),
        }),
        Box::new(Add {
            width: VMWidth::Lower64,
        }),
        Box::new(StoreRegister {
            width: VMWidth::Lower64,
            destination: register,
        }),
    ]
}

pub fn reserve(amount: u64) -> Vec<Box<dyn Encode>> {
    vec![
        Box::new(LoadRegister {
            width: VMWidth::Lower64,
            source: VMReg::Rsp,
        }),
        Box::new(LoadImmediate {
            width: VMWidth::Lower64,
            source: amount.to_le_bytes().to_vec(),
        }),
        Box::new(Sub {
            width: VMWidth::Lower64,
        }),
        Box::new(StoreRegister {
            width: VMWidth::Lower64,
            destination: VMReg::Rsp,
        }),
    ]
}

pub fn release(amount: u64) -> Vec<Box<dyn Encode>> {
    vec![
        Box::new(LoadRegister {
            width: VMWidth::Lower64,
            source: VMReg::Rsp,
        }),
        Box::new(LoadImmediate {
            width: VMWidth::Lower64,
            source: amount.to_le_bytes().to_vec(),
        }),
        Box::new(Add {
            width: VMWidth::Lower64,
        }),
        Box::new(StoreRegister {
            width: VMWidth::Lower64,
            destination: VMReg::Rsp,
        }),
    ]
}

pub fn invoke(engine: &mut Engine, target: VMReg) -> Vec<Box<dyn Encode>> {
    vec![
        Box::new(LoadRegister {
            width: VMWidth::Lower64,
            source: target,
        }),
        Box::new(Branch::call(&mut engine.rt.mapper)),
    ]
}

pub fn import(engine: &mut Engine, def: ImportDef) -> Vec<Box<dyn Encode>> {
    let mut instructions = Vec::<Box<dyn Encode>>::new();
    instructions.extend(set_register(VMReg::Rcx, engine.rt.mapper.index(def) as u64));
    instructions.extend(call(engine, FnDef::Resolve));
    instructions
}

pub fn call(engine: &mut Engine, def: FnDef) -> Vec<Box<dyn Encode>> {
    let displacement = engine.rt.lookup(engine.rt.function_labels[&def]) as i32;
    vec![
        Box::new(LoadAddress {
            source: VMMem {
                base: VMReg::VImage,
                index: VMReg::None,
                scale: 1,
                displacement,
                segment: VMSeg::None,
            },
        }),
        Box::new(Branch::call(&mut engine.rt.mapper)),
    ]
}

pub fn load_register(source: VMReg) -> Vec<Box<dyn Encode>> {
    vec![Box::new(LoadRegister {
        width: VMWidth::Lower64,
        source,
    })]
}

pub fn store_register(destination: VMReg) -> Vec<Box<dyn Encode>> {
    vec![Box::new(StoreRegister {
        width: VMWidth::Lower64,
        destination,
    })]
}

pub fn mask(source: Option<VMReg>, mask: u64) -> Vec<Box<dyn Encode>> {
    let mut instructions = Vec::<Box<dyn Encode>>::new();

    if let Some(source) = source {
        instructions.push(Box::new(LoadRegister {
            width: VMWidth::Lower64,
            source,
        }));
    }
    instructions.push(Box::new(LoadImmediate {
        width: VMWidth::Lower64,
        source: mask.to_le_bytes().to_vec(),
    }));
    instructions.push(Box::new(And {
        width: VMWidth::Lower64,
    }));
    instructions
}

pub fn sub(a: Option<VMReg>, b: Option<VMReg>) -> Vec<Box<dyn Encode>> {
    let mut instructions = Vec::<Box<dyn Encode>>::new();

    if let Some(reg) = a {
        instructions.push(Box::new(LoadRegister {
            width: VMWidth::Lower64,
            source: reg,
        }));
    }
    if let Some(reg) = b {
        instructions.push(Box::new(LoadRegister {
            width: VMWidth::Lower64,
            source: reg,
        }));
    }
    instructions.push(Box::new(Sub {
        width: VMWidth::Lower64,
    }));
    instructions
}

pub fn add(a: Option<VMReg>, b: Option<VMReg>) -> Vec<Box<dyn Encode>> {
    let mut instructions = Vec::<Box<dyn Encode>>::new();

    if let Some(reg) = a {
        instructions.push(Box::new(LoadRegister {
            width: VMWidth::Lower64,
            source: reg,
        }));
    }
    if let Some(reg) = b {
        instructions.push(Box::new(LoadRegister {
            width: VMWidth::Lower64,
            source: reg,
        }));
    }
    instructions.push(Box::new(Add {
        width: VMWidth::Lower64,
    }));
    instructions
}

pub fn mul_lower(a: Option<VMReg>, b: Option<VMReg>) -> Vec<Box<dyn Encode>> {
    let mut instructions = Vec::<Box<dyn Encode>>::new();

    if let Some(reg) = a {
        instructions.push(Box::new(LoadRegister {
            width: VMWidth::Lower64,
            source: reg,
        }));
    }
    if let Some(reg) = b {
        instructions.push(Box::new(LoadRegister {
            width: VMWidth::Lower64,
            source: reg,
        }));
    }
    instructions.push(Box::new(Mul {
        width: VMWidth::SLower64,
    }));
    instructions.push(Box::new(Push::new()));
    instructions.push(Box::new(Discard::new()));
    instructions.push(Box::new(Pop::new()));

    instructions
}

pub fn mul_higher(a: Option<VMReg>, b: Option<VMReg>) -> Vec<Box<dyn Encode>> {
    let mut instructions = Vec::<Box<dyn Encode>>::new();

    if let Some(reg) = a {
        instructions.push(Box::new(LoadRegister {
            width: VMWidth::Lower64,
            source: reg,
        }));
    }
    if let Some(reg) = b {
        instructions.push(Box::new(LoadRegister {
            width: VMWidth::Lower64,
            source: reg,
        }));
    }
    instructions.push(Box::new(Mul {
        width: VMWidth::Lower64,
    }));
    instructions.push(Box::new(Discard::new()));

    instructions
}

pub fn xor(a: Option<VMReg>, b: Option<VMReg>) -> Vec<Box<dyn Encode>> {
    let mut instructions = Vec::<Box<dyn Encode>>::new();

    if let Some(reg) = a {
        instructions.push(Box::new(LoadRegister {
            width: VMWidth::Lower64,
            source: reg,
        }));
    }
    if let Some(reg) = b {
        instructions.push(Box::new(LoadRegister {
            width: VMWidth::Lower64,
            source: reg,
        }));
    }
    instructions.push(Box::new(Xor {
        width: VMWidth::Lower64,
    }));
    instructions
}

pub fn and(a: Option<VMReg>, b: Option<VMReg>) -> Vec<Box<dyn Encode>> {
    let mut instructions = Vec::<Box<dyn Encode>>::new();

    if let Some(reg) = a {
        instructions.push(Box::new(LoadRegister {
            width: VMWidth::Lower64,
            source: reg,
        }));
    }
    if let Some(reg) = b {
        instructions.push(Box::new(LoadRegister {
            width: VMWidth::Lower64,
            source: reg,
        }));
    }
    instructions.push(Box::new(And {
        width: VMWidth::Lower64,
    }));
    instructions
}

pub fn or(a: Option<VMReg>, b: Option<VMReg>) -> Vec<Box<dyn Encode>> {
    let mut instructions = Vec::<Box<dyn Encode>>::new();

    if let Some(reg) = a {
        instructions.push(Box::new(LoadRegister {
            width: VMWidth::Lower64,
            source: reg,
        }));
    }
    if let Some(reg) = b {
        instructions.push(Box::new(LoadRegister {
            width: VMWidth::Lower64,
            source: reg,
        }));
    }
    instructions.push(Box::new(Or {
        width: VMWidth::Lower64,
    }));
    instructions
}

pub fn shr(a: Option<VMReg>, b: Option<VMReg>) -> Vec<Box<dyn Encode>> {
    let mut instructions = Vec::<Box<dyn Encode>>::new();

    if let Some(reg) = a {
        instructions.push(Box::new(LoadRegister {
            width: VMWidth::Lower64,
            source: reg,
        }));
    }
    if let Some(reg) = b {
        instructions.push(Box::new(LoadRegister {
            width: VMWidth::Lower64,
            source: reg,
        }));
    }
    instructions.push(Box::new(Shr {
        width: VMWidth::Lower64,
    }));
    instructions
}

pub fn compute_memory(
    base: VMReg,
    index: VMReg,
    scale: u8,
    displacement: i32,
    segment: VMSeg,
) -> Vec<Box<dyn Encode>> {
    vec![Box::new(LoadAddress {
        source: VMMem {
            base,
            index,
            scale,
            displacement,
            segment,
        },
    })]
}

pub fn load_memory(
    base: VMReg,
    index: VMReg,
    scale: u8,
    displacement: i32,
    segment: VMSeg,
    width: VMWidth,
) -> Vec<Box<dyn Encode>> {
    let mut instructions = Vec::<Box<dyn Encode>>::new();
    instructions.extend(compute_memory(base, index, scale, displacement, segment));
    instructions.push(Box::new(LoadMemory { width }));
    instructions
}

pub fn store_immediate(
    base: VMReg,
    index: VMReg,
    scale: u8,
    displacement: i32,
    value: u64,
) -> Vec<Box<dyn Encode>> {
    vec![
        Box::new(LoadImmediate {
            width: VMWidth::Lower64,
            source: value.to_le_bytes().to_vec(),
        }),
        Box::new(LoadAddress {
            source: VMMem {
                base,
                index,
                scale,
                displacement,
                segment: VMSeg::None,
            },
        }),
        Box::new(StoreMemory {
            width: VMWidth::Lower64,
        }),
    ]
}

pub fn flag(engine: &mut Engine, flag: Flag) -> Vec<Box<dyn Encode>> {
    let mask = 1u64 << engine.rt.mapper.index(flag);

    vec![
        Box::new(LoadRegister {
            width: VMWidth::Lower64,
            source: VMReg::Flags,
        }),
        Box::new(LoadImmediate {
            width: VMWidth::Lower64,
            source: mask.to_le_bytes().to_vec(),
        }),
        Box::new(And {
            width: VMWidth::Lower64,
        }),
    ]
}

pub fn discard() -> Vec<Box<dyn Encode>> {
    vec![Box::new(Discard::new())]
}
