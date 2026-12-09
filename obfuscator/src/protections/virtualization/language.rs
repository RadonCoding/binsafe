use crate::engine::Engine;
use runtime::runtime::{DataDef, FnDef, ImportDef};
use runtime::vm::bytecode::{Expression, Flag, VMAction, VMMemory, VMRegister, VMSegment, VMWidth};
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
    Register(VMRegister),
}

pub(super) fn immediate(value: u64) -> Vec<Box<dyn Encode>> {
    vec![Box::new(LoadImmediate {
        width: VMWidth::Lower64,
        source: value.to_le_bytes().to_vec(),
        keys: Default::default(),
    })]
}

pub(super) fn skip<F: FnOnce(&mut Engine) -> Vec<Box<dyn Encode>>>(
    engine: &mut Engine,
    register: VMRegister,
    condition: Expression,
    body: F,
) -> Vec<Box<dyn Encode>> {
    let body = body(engine);
    let mut instructions = Vec::<Box<dyn Encode>>::new();
    instructions.push(Box::new(LoadRegister {
        width: VMWidth::Lower64,
        source: register,
        keys: Default::default(),
    }));
    instructions.push(Box::new(LoadRegister {
        width: VMWidth::Lower64,
        source: register,
        keys: Default::default(),
    }));
    instructions.push(Box::new(And {
        width: VMWidth::Lower64,
        keys: Default::default(),
    }));
    instructions.push(Box::new(Discard::new()));
    instructions.push(Box::new(Block::skip(condition, body)));
    instructions
}

pub(crate) fn foreach<F: FnOnce(&mut Engine) -> Vec<Box<dyn Encode>>>(
    engine: &mut Engine,
    counter: VMRegister,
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
                keys: Default::default(),
            }));
        }
        Bound::Register(reg) => {
            operations.push(Box::new(LoadRegister {
                width: VMWidth::Lower64,
                source: reg,
                keys: Default::default(),
            }));
        }
    }

    operations.push(Box::new(Sub {
        width: VMWidth::Lower64,
        keys: Default::default(),
    }));
    operations.push(Box::new(Discard::new()));

    let source = Label::source();

    operations.push(Box::new(source));
    operations.push(Box::new(LoadImmediate {
        width: VMWidth::SLower16,
        source: vec![0, 0],
        keys: Default::default(),
    }));
    operations.push(Box::new(Branch::when(
        VMAction::Skip,
        Expression::cmp(Flag::Carry, 1),
    )));

    jumps.push(Jump {
        source,
        destination: Target::Label(destination),
    });

    let block = Box::new(Block::new(operations, jumps));

    match bound {
        Bound::Register(register) => {
            let condition = Expression::cmp(Flag::Zero, 1);
            skip(engine, register, condition, |_| vec![block])
        }
        Bound::Immediate(_) => vec![block],
    }
}

pub(crate) fn repeat<F: FnOnce(&mut Engine) -> Vec<Box<dyn Encode>>>(
    engine: &mut Engine,
    register: VMRegister,
    condition: Expression,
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
        keys: Default::default(),
    }));
    operations.push(Box::new(LoadRegister {
        width: VMWidth::Lower64,
        source: register,
        keys: Default::default(),
    }));
    operations.push(Box::new(And {
        width: VMWidth::Lower64,
        keys: Default::default(),
    }));
    operations.push(Box::new(Discard::new()));

    operations.push(Box::new(source));
    operations.push(Box::new(LoadImmediate {
        width: VMWidth::SLower16,
        source: vec![0, 0],
        keys: Default::default(),
    }));
    operations.push(Box::new(Branch::when(VMAction::Skip, condition)));

    vec![Box::new(Block::new(
        operations,
        vec![Jump {
            source,
            destination: Target::Label(destination),
        }],
    ))]
}

pub(crate) fn forever<F: FnOnce(&mut Engine) -> Vec<Box<dyn Encode>>>(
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
        keys: Default::default(),
    }));
    operations.push(Box::new(Branch::when(
        VMAction::Skip,
        Expression::cmp(Flag::Carry, 1),
    )));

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
    compute_memory(
        VMRegister::VImage,
        VMRegister::None,
        1,
        displacement,
        VMSegment::None,
    )
}

pub fn load_data(engine: &mut Engine, def: DataDef, width: VMWidth) -> Vec<Box<dyn Encode>> {
    let displacement = engine.rt.lookup(engine.rt.data_labels[&def]) as i32;
    load_memory(
        VMRegister::VImage,
        VMRegister::None,
        1,
        displacement,
        VMSegment::None,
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
        VMRegister::VImage,
        VMRegister::None,
        1,
        displacement,
        VMSegment::None,
        width,
    )
}

pub fn store_data_at(engine: &mut Engine, def: DataDef, offset: i32) -> Vec<Box<dyn Encode>> {
    let displacement = engine.rt.lookup(engine.rt.data_labels[&def]) as i32 + offset;
    let mut instructions = Vec::<Box<dyn Encode>>::new();
    instructions.extend(compute_memory(
        VMRegister::VImage,
        VMRegister::None,
        1,
        displacement,
        VMSegment::None,
    ));
    instructions.push(Box::new(StoreMemory {
        width: VMWidth::Lower64,
        keys: Default::default(),
    }));
    instructions
}

pub(super) fn load_absolute(
    engine: &mut Engine,
    def: DataDef,
    register: VMRegister,
) -> Vec<Box<dyn Encode>> {
    let mut operations = Vec::<Box<dyn Encode>>::new();

    operations.extend(compute_data(engine, def));
    operations.extend(store_register(register));

    operations.extend(load_register(register));
    operations.extend(load_memory(
        register,
        VMRegister::None,
        1,
        0,
        VMSegment::None,
        VMWidth::SLower32,
    ));
    operations.extend(add(None, None));
    operations.extend(store_register(register));

    operations
}

pub(crate) fn timestamp() -> Vec<Box<dyn Encode>> {
    vec![
        Box::new(Timestamp::new()),
        Box::new(LoadImmediate {
            width: VMWidth::Lower64,
            source: 0x20u64.to_le_bytes().to_vec(),
            keys: Default::default(),
        }),
        Box::new(Shl {
            width: VMWidth::Lower64,
            keys: Default::default(),
        }),
        Box::new(Or {
            width: VMWidth::Lower64,
            keys: Default::default(),
        }),
    ]
}

pub(crate) fn cpuid(leaf: u32, subleaf: u32) -> Vec<Box<dyn Encode>> {
    let mut instructions = Vec::<Box<dyn Encode>>::new();
    instructions.extend(immediate(leaf as u64));
    instructions.extend(immediate(subleaf as u64));
    instructions.push(Box::new(Cpuid::new()));
    instructions
}

pub(crate) fn reciprocal(value: u32) -> Vec<Box<dyn Encode>> {
    let mut instructions = Vec::<Box<dyn Encode>>::new();
    instructions.extend(immediate(value as u64));
    instructions.push(Box::new(Reciprocal::new()));
    instructions
}

pub(super) fn set_register(register: VMRegister, value: u64) -> Vec<Box<dyn Encode>> {
    vec![
        Box::new(LoadImmediate {
            width: VMWidth::Lower64,
            source: value.to_le_bytes().to_vec(),
            keys: Default::default(),
        }),
        Box::new(StoreRegister {
            width: VMWidth::Lower64,
            destination: register,
            keys: Default::default(),
        }),
    ]
}

fn increment(register: VMRegister, amount: u64) -> Vec<Box<dyn Encode>> {
    vec![
        Box::new(LoadRegister {
            width: VMWidth::Lower64,
            source: register,
            keys: Default::default(),
        }),
        Box::new(LoadImmediate {
            width: VMWidth::Lower64,
            source: amount.to_le_bytes().to_vec(),
            keys: Default::default(),
        }),
        Box::new(Add {
            width: VMWidth::Lower64,
            keys: Default::default(),
        }),
        Box::new(StoreRegister {
            width: VMWidth::Lower64,
            destination: register,
            keys: Default::default(),
        }),
    ]
}

pub(super) fn reserve(amount: u64) -> Vec<Box<dyn Encode>> {
    vec![
        Box::new(LoadRegister {
            width: VMWidth::Lower64,
            source: VMRegister::Rsp,
            keys: Default::default(),
        }),
        Box::new(LoadImmediate {
            width: VMWidth::Lower64,
            source: amount.to_le_bytes().to_vec(),
            keys: Default::default(),
        }),
        Box::new(Sub {
            width: VMWidth::Lower64,
            keys: Default::default(),
        }),
        Box::new(StoreRegister {
            width: VMWidth::Lower64,
            destination: VMRegister::Rsp,
            keys: Default::default(),
        }),
    ]
}

pub(super) fn release(amount: u64) -> Vec<Box<dyn Encode>> {
    vec![
        Box::new(LoadRegister {
            width: VMWidth::Lower64,
            source: VMRegister::Rsp,
            keys: Default::default(),
        }),
        Box::new(LoadImmediate {
            width: VMWidth::Lower64,
            source: amount.to_le_bytes().to_vec(),
            keys: Default::default(),
        }),
        Box::new(Add {
            width: VMWidth::Lower64,
            keys: Default::default(),
        }),
        Box::new(StoreRegister {
            width: VMWidth::Lower64,
            destination: VMRegister::Rsp,
            keys: Default::default(),
        }),
    ]
}

pub(crate) fn invoke(_engine: &mut Engine, target: Option<VMRegister>) -> Vec<Box<dyn Encode>> {
    let mut instructions = Vec::new();

    if let Some(target) = target {
        instructions.extend(load_register(target));
    }

    instructions.push(Box::new(Branch::call()));
    instructions
}

pub fn import(engine: &mut Engine, def: ImportDef) -> Vec<Box<dyn Encode>> {
    let mut instructions = Vec::<Box<dyn Encode>>::new();
    instructions.extend(set_register(
        VMRegister::Rcx,
        engine.rt.mapper.index(def) as u64,
    ));
    instructions.extend(call(engine, FnDef::Resolve));
    instructions
}

pub fn call(engine: &mut Engine, def: FnDef) -> Vec<Box<dyn Encode>> {
    let displacement = engine.rt.lookup(engine.rt.function_labels[&def]) as i32;
    vec![
        Box::new(LoadAddress {
            source: VMMemory {
                base: VMRegister::VImage,
                index: VMRegister::None,
                scale: 1,
                displacement,
                segment: VMSegment::None,
            },
            keys: Default::default(),
        }),
        Box::new(Branch::call()),
    ]
}

pub(super) fn load_register(source: VMRegister) -> Vec<Box<dyn Encode>> {
    vec![Box::new(LoadRegister {
        width: VMWidth::Lower64,
        source,
        keys: Default::default(),
    })]
}

pub(super) fn store_register(destination: VMRegister) -> Vec<Box<dyn Encode>> {
    vec![Box::new(StoreRegister {
        width: VMWidth::Lower64,
        destination,
        keys: Default::default(),
    })]
}

pub(super) fn move_register(destination: VMRegister, source: VMRegister) -> Vec<Box<dyn Encode>> {
    let mut instructions = load_register(source);
    instructions.extend(store_register(destination));
    instructions
}

pub(super) fn mask(source: Option<VMRegister>, mask: u64) -> Vec<Box<dyn Encode>> {
    let mut instructions = Vec::<Box<dyn Encode>>::new();

    if let Some(source) = source {
        instructions.push(Box::new(LoadRegister {
            width: VMWidth::Lower64,
            source,
            keys: Default::default(),
        }));
    }
    instructions.push(Box::new(LoadImmediate {
        width: VMWidth::Lower64,
        source: mask.to_le_bytes().to_vec(),
        keys: Default::default(),
    }));
    instructions.push(Box::new(And {
        width: VMWidth::Lower64,
        keys: Default::default(),
    }));
    instructions
}

pub(super) fn sub(a: Option<VMRegister>, b: Option<VMRegister>) -> Vec<Box<dyn Encode>> {
    let mut instructions = Vec::<Box<dyn Encode>>::new();

    if let Some(reg) = a {
        instructions.push(Box::new(LoadRegister {
            width: VMWidth::Lower64,
            source: reg,
            keys: Default::default(),
        }));
    }
    if let Some(reg) = b {
        instructions.push(Box::new(LoadRegister {
            width: VMWidth::Lower64,
            source: reg,
            keys: Default::default(),
        }));
    }
    instructions.push(Box::new(Sub {
        width: VMWidth::Lower64,
        keys: Default::default(),
    }));
    instructions
}

pub(super) fn add(a: Option<VMRegister>, b: Option<VMRegister>) -> Vec<Box<dyn Encode>> {
    let mut instructions = Vec::<Box<dyn Encode>>::new();

    if let Some(reg) = a {
        instructions.push(Box::new(LoadRegister {
            width: VMWidth::Lower64,
            source: reg,
            keys: Default::default(),
        }));
    }
    if let Some(reg) = b {
        instructions.push(Box::new(LoadRegister {
            width: VMWidth::Lower64,
            source: reg,
            keys: Default::default(),
        }));
    }
    instructions.push(Box::new(Add {
        width: VMWidth::Lower64,
        keys: Default::default(),
    }));
    instructions
}

pub(super) fn mul_lower(a: Option<VMRegister>, b: Option<VMRegister>) -> Vec<Box<dyn Encode>> {
    let mut instructions = Vec::<Box<dyn Encode>>::new();

    if let Some(reg) = a {
        instructions.push(Box::new(LoadRegister {
            width: VMWidth::Lower64,
            source: reg,
            keys: Default::default(),
        }));
    }
    if let Some(reg) = b {
        instructions.push(Box::new(LoadRegister {
            width: VMWidth::Lower64,
            source: reg,
            keys: Default::default(),
        }));
    }
    instructions.push(Box::new(Mul {
        width: VMWidth::SLower64,
        keys: Default::default(),
    }));
    instructions.push(Box::new(Push::new()));
    instructions.push(Box::new(Discard::new()));
    instructions.push(Box::new(Pop::new()));

    instructions
}

pub(super) fn mul_higher(a: Option<VMRegister>, b: Option<VMRegister>) -> Vec<Box<dyn Encode>> {
    let mut instructions = Vec::<Box<dyn Encode>>::new();

    if let Some(reg) = a {
        instructions.push(Box::new(LoadRegister {
            width: VMWidth::Lower64,
            source: reg,
            keys: Default::default(),
        }));
    }
    if let Some(reg) = b {
        instructions.push(Box::new(LoadRegister {
            width: VMWidth::Lower64,
            source: reg,
            keys: Default::default(),
        }));
    }
    instructions.push(Box::new(Mul {
        width: VMWidth::Lower64,
        keys: Default::default(),
    }));
    instructions.push(Box::new(Discard::new()));

    instructions
}

pub(super) fn xor(a: Option<VMRegister>, b: Option<VMRegister>) -> Vec<Box<dyn Encode>> {
    let mut instructions = Vec::<Box<dyn Encode>>::new();

    if let Some(reg) = a {
        instructions.push(Box::new(LoadRegister {
            width: VMWidth::Lower64,
            source: reg,
            keys: Default::default(),
        }));
    }
    if let Some(reg) = b {
        instructions.push(Box::new(LoadRegister {
            width: VMWidth::Lower64,
            source: reg,
            keys: Default::default(),
        }));
    }
    instructions.push(Box::new(Xor {
        width: VMWidth::Lower64,
        keys: Default::default(),
    }));
    instructions
}

pub(super) fn and(a: Option<VMRegister>, b: Option<VMRegister>) -> Vec<Box<dyn Encode>> {
    let mut instructions = Vec::<Box<dyn Encode>>::new();

    if let Some(reg) = a {
        instructions.push(Box::new(LoadRegister {
            width: VMWidth::Lower64,
            source: reg,
            keys: Default::default(),
        }));
    }
    if let Some(reg) = b {
        instructions.push(Box::new(LoadRegister {
            width: VMWidth::Lower64,
            source: reg,
            keys: Default::default(),
        }));
    }
    instructions.push(Box::new(And {
        width: VMWidth::Lower64,
        keys: Default::default(),
    }));
    instructions
}

pub(super) fn or(a: Option<VMRegister>, b: Option<VMRegister>) -> Vec<Box<dyn Encode>> {
    let mut instructions = Vec::<Box<dyn Encode>>::new();

    if let Some(reg) = a {
        instructions.push(Box::new(LoadRegister {
            width: VMWidth::Lower64,
            source: reg,
            keys: Default::default(),
        }));
    }
    if let Some(reg) = b {
        instructions.push(Box::new(LoadRegister {
            width: VMWidth::Lower64,
            source: reg,
            keys: Default::default(),
        }));
    }
    instructions.push(Box::new(Or {
        width: VMWidth::Lower64,
        keys: Default::default(),
    }));
    instructions
}

pub(super) fn shr(a: Option<VMRegister>, b: Option<VMRegister>) -> Vec<Box<dyn Encode>> {
    let mut instructions = Vec::<Box<dyn Encode>>::new();

    if let Some(reg) = a {
        instructions.push(Box::new(LoadRegister {
            width: VMWidth::Lower64,
            source: reg,
            keys: Default::default(),
        }));
    }
    if let Some(reg) = b {
        instructions.push(Box::new(LoadRegister {
            width: VMWidth::Lower64,
            source: reg,
            keys: Default::default(),
        }));
    }
    instructions.push(Box::new(Shr {
        width: VMWidth::Lower64,
        keys: Default::default(),
    }));
    instructions
}

pub(super) fn compute_memory(
    base: VMRegister,
    index: VMRegister,
    scale: u8,
    displacement: i32,
    segment: VMSegment,
) -> Vec<Box<dyn Encode>> {
    vec![Box::new(LoadAddress {
        source: VMMemory {
            base,
            index,
            scale,
            displacement,
            segment,
        },
        keys: Default::default(),
    })]
}

pub(super) fn load_memory(
    base: VMRegister,
    index: VMRegister,
    scale: u8,
    displacement: i32,
    segment: VMSegment,
    width: VMWidth,
) -> Vec<Box<dyn Encode>> {
    let mut instructions = Vec::<Box<dyn Encode>>::new();
    instructions.extend(compute_memory(base, index, scale, displacement, segment));
    instructions.push(Box::new(LoadMemory {
        keys: Default::default(),
        width,
    }));
    instructions
}

pub(super) fn store_immediate(
    base: VMRegister,
    index: VMRegister,
    scale: u8,
    displacement: i32,
    value: u64,
) -> Vec<Box<dyn Encode>> {
    vec![
        Box::new(LoadImmediate {
            width: VMWidth::Lower64,
            source: value.to_le_bytes().to_vec(),
            keys: Default::default(),
        }),
        Box::new(LoadAddress {
            source: VMMemory {
                base,
                index,
                scale,
                displacement,
                segment: VMSegment::None,
            },
            keys: Default::default(),
        }),
        Box::new(StoreMemory {
            width: VMWidth::Lower64,
            keys: Default::default(),
        }),
    ]
}

pub fn flag(engine: &mut Engine, flag: Flag) -> Vec<Box<dyn Encode>> {
    let mask = 1u64 << engine.rt.mapper.index(flag);

    vec![
        Box::new(LoadRegister {
            width: VMWidth::Lower64,
            source: VMRegister::Flags,
            keys: Default::default(),
        }),
        Box::new(LoadImmediate {
            width: VMWidth::Lower64,
            source: mask.to_le_bytes().to_vec(),
            keys: Default::default(),
        }),
        Box::new(And {
            width: VMWidth::Lower64,
            keys: Default::default(),
        }),
    ]
}

pub(crate) fn discard() -> Vec<Box<dyn Encode>> {
    vec![Box::new(Discard::new())]
}
