use iced_x86::{Code, Instruction, OpKind};

use crate::vm::bytecode::{Flag, VMCondition, VMLogic, VMMemory, VMRegister, VMWidth};
use crate::vm::encoders::block::Block;
use crate::vm::encoders::load_address::LoadAddress;
use crate::vm::encoders::load_immediate::LoadImmediate;
use crate::vm::encoders::store_memory::StoreMemory;
use crate::vm::encoders::store_register::StoreRegister;
use crate::vm::encoders::Encode;

pub fn encode(
    mapper: &mut crate::mapper::Mapper,
    instruction: &Instruction,
) -> Option<Vec<Box<dyn Encode>>> {
    let code = instruction.code();

    let (logic, conditions) = match code {
        // SETE = ZF=1
        Code::Sete_rm8 => (VMLogic::SAND, vec![VMCondition::cmp(mapper, Flag::Zero, 0)]),
        // SETNE = ZF=0
        Code::Setne_rm8 => (VMLogic::SAND, vec![VMCondition::cmp(mapper, Flag::Zero, 1)]),
        // SETA = CF=0 AND ZF=0
        Code::Seta_rm8 => (
            VMLogic::SOR,
            vec![
                VMCondition::cmp(mapper, Flag::Carry, 1),
                VMCondition::cmp(mapper, Flag::Zero, 1),
            ],
        ),
        // SETAE = CF=0
        Code::Setae_rm8 => (
            VMLogic::SAND,
            vec![VMCondition::cmp(mapper, Flag::Carry, 1)],
        ),
        // SETB = CF=1
        Code::Setb_rm8 => (
            VMLogic::SAND,
            vec![VMCondition::cmp(mapper, Flag::Carry, 0)],
        ),
        // SETBE = CF=1 OR ZF=1
        Code::Setbe_rm8 => (
            VMLogic::SAND,
            vec![
                VMCondition::cmp(mapper, Flag::Carry, 0),
                VMCondition::cmp(mapper, Flag::Zero, 0),
            ],
        ),
        // SETG = ZF=0 AND SF=OF
        Code::Setg_rm8 => (
            VMLogic::SOR,
            vec![
                VMCondition::cmp(mapper, Flag::Zero, 1),
                VMCondition::neq(mapper, Flag::Sign, Flag::Overflow),
            ],
        ),
        // SETGE = SF=OF
        Code::Setge_rm8 => (
            VMLogic::SAND,
            vec![VMCondition::neq(mapper, Flag::Sign, Flag::Overflow)],
        ),
        // SETL = SF<>OF
        Code::Setl_rm8 => (
            VMLogic::SAND,
            vec![VMCondition::eq(mapper, Flag::Sign, Flag::Overflow)],
        ),
        // SETLE = ZF=1 OR SF<>OF
        Code::Setle_rm8 => (
            VMLogic::SAND,
            vec![
                VMCondition::cmp(mapper, Flag::Zero, 0),
                VMCondition::eq(mapper, Flag::Sign, Flag::Overflow),
            ],
        ),
        // SETNO = OF=0
        Code::Setno_rm8 => (
            VMLogic::SAND,
            vec![VMCondition::cmp(mapper, Flag::Overflow, 1)],
        ),
        // SETNP = PF=0
        Code::Setnp_rm8 => (
            VMLogic::SAND,
            vec![VMCondition::cmp(mapper, Flag::Parity, 1)],
        ),
        // SETNS = SF=0
        Code::Setns_rm8 => (VMLogic::SAND, vec![VMCondition::cmp(mapper, Flag::Sign, 1)]),
        // SETO = OF=1
        Code::Seto_rm8 => (
            VMLogic::SAND,
            vec![VMCondition::cmp(mapper, Flag::Overflow, 0)],
        ),
        // SETP = PF=1
        Code::Setp_rm8 => (
            VMLogic::SAND,
            vec![VMCondition::cmp(mapper, Flag::Parity, 0)],
        ),
        // SETS = SF=1
        Code::Sets_rm8 => (VMLogic::SAND, vec![VMCondition::cmp(mapper, Flag::Sign, 0)]),
        _ => panic!("unsupported code: {:?}", instruction.code()),
    };

    let zero = || -> Box<dyn Encode> {
        Box::new(LoadImmediate {
            width: VMWidth::Lower8,
            source: vec![0],
            keys: Default::default(),
        })
    };
    let one = || -> Box<dyn Encode> {
        Box::new(LoadImmediate {
            width: VMWidth::Lower8,
            source: vec![1],
            keys: Default::default(),
        })
    };

    let mut operations = Vec::<Box<dyn Encode>>::new();

    let body: Vec<Box<dyn Encode>>;

    match instruction.op0_kind() {
        OpKind::Register => {
            let destination_register = VMRegister::from(instruction.op0_register());

            operations.push(zero());
            operations.push(Box::new(StoreRegister {
                width: VMWidth::Lower8,
                destination: destination_register,
                keys: Default::default(),
            }));
            body = vec![
                one(),
                Box::new(StoreRegister {
                    width: VMWidth::Lower8,
                    destination: destination_register,
                    keys: Default::default(),
                }),
            ];
        }
        OpKind::Memory => {
            operations.push(zero());
            operations.push(Box::new(LoadAddress {
                source: VMMemory::from(instruction),
                keys: Default::default(),
            }));
            operations.push(Box::new(StoreMemory {
                width: VMWidth::Lower8,
                keys: Default::default(),
            }));
            body = vec![
                one(),
                Box::new(LoadAddress {
                    source: VMMemory::from(instruction),
                    keys: Default::default(),
                }),
                Box::new(StoreMemory {
                    width: VMWidth::Lower8,
                    keys: Default::default(),
                }),
            ];
        }
        _ => unreachable!(),
    }

    operations.push(Box::new(Block::skip(logic, conditions, body)));

    Some(operations)
}
