use iced_x86::{Code, Instruction, OpKind};

use crate::vm::bytecode::{Expression, Flag, VMAction, VMMemory, VMRegister, VMSegment, VMWidth};
use crate::vm::encoders::back::Back;
use crate::vm::encoders::load_address::LoadAddress;
use crate::vm::encoders::load_immediate::LoadImmediate;
use crate::vm::encoders::load_memory::LoadMemory;
use crate::vm::encoders::load_register::LoadRegister;
use crate::vm::encoders::{branch::Branch, Encode};
use crate::vm::lifters::operation_width;

pub(crate) fn encode(
    _mapper: &mut crate::mapper::Mapper,
    instruction: &Instruction,
) -> Option<Vec<Box<dyn Encode>>> {
    let code = instruction.code();

    match code {
        Code::Jmp_rm64 => match instruction.op0_kind() {
            OpKind::Register => {
                let source_register = VMRegister::from(instruction.op0_register());
                Some(vec![
                    Box::new(LoadRegister {
                        width: VMWidth::Lower64,
                        source: source_register,
                        keys: Default::default(),
                    }),
                    Box::new(Branch::jump()),
                ])
            }
            OpKind::Memory => Some(vec![
                Box::new(LoadAddress {
                    source: VMMemory::from(instruction),
                    keys: Default::default(),
                }),
                Box::new(LoadMemory {
                    width: VMWidth::Lower64,
                    keys: Default::default(),
                }),
                Box::new(Branch::jump()),
            ]),
            _ => unreachable!(),
        },

        Code::Jmp_rel32_64 | Code::Jmp_rel8_64 => {
            let displacement = instruction.memory_displacement64().try_into().unwrap();

            Some(vec![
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
                Box::new(Branch::jump()),
            ])
        }

        Code::Call_rel32_64 => {
            let displacement = instruction.memory_displacement64().try_into().unwrap();

            Some(vec![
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
            ])
        }

        Code::Retnq | Code::Retnq_imm16 => {
            let immediate_width = if instruction.op_count() > 0 {
                operation_width(instruction, 0)
            } else {
                VMWidth::Lower8
            };

            let immediate_source = if instruction.op_count() > 0 {
                instruction.immediate16()
            } else {
                0
            };

            Some(vec![
                Box::new(LoadImmediate {
                    width: immediate_width,
                    source: immediate_source.to_le_bytes()[..immediate_width.size()].to_vec(),
                    keys: Default::default(),
                }),
                Box::new(Back {
                    keys: Default::default(),
                }),
            ])
        }

        Code::Call_rm64 => match instruction.op0_kind() {
            OpKind::Register => {
                let source_register = VMRegister::from(instruction.op0_register());
                Some(vec![
                    Box::new(LoadRegister {
                        width: VMWidth::Lower64,
                        source: source_register,
                        keys: Default::default(),
                    }),
                    Box::new(Branch::call()),
                ])
            }
            OpKind::Memory => Some(vec![
                Box::new(LoadAddress {
                    source: VMMemory::from(instruction),
                    keys: Default::default(),
                }),
                Box::new(LoadMemory {
                    width: VMWidth::Lower64,
                    keys: Default::default(),
                }),
                Box::new(Branch::call()),
            ]),
            _ => unreachable!(),
        },

        _ => {
            let displacement = instruction.memory_displacement64().try_into().unwrap();

            let predicate = match code {
                // JA = CF=0 AND ZF=0
                Code::Ja_rel32_64 | Code::Ja_rel8_64 => Expression::all(vec![
                    Expression::cmp(Flag::Carry, 0),
                    Expression::cmp(Flag::Zero, 0),
                ]),
                // JAE = CF=0
                Code::Jae_rel32_64 | Code::Jae_rel8_64 => Expression::cmp(Flag::Carry, 0),
                // JB = CF=1
                Code::Jb_rel32_64 | Code::Jb_rel8_64 => Expression::cmp(Flag::Carry, 1),
                // JBE = CF=1 OR ZF=1
                Code::Jbe_rel32_64 | Code::Jbe_rel8_64 => Expression::any(vec![
                    Expression::cmp(Flag::Carry, 1),
                    Expression::cmp(Flag::Zero, 1),
                ]),
                // JE = ZF=1
                Code::Je_rel32_64 | Code::Je_rel8_64 => Expression::cmp(Flag::Zero, 1),
                // JG = ZF=0 AND SF=OF
                Code::Jg_rel32_64 | Code::Jg_rel8_64 => Expression::all(vec![
                    Expression::cmp(Flag::Zero, 0),
                    Expression::eq(Flag::Sign, Flag::Overflow),
                ]),
                // JGE = SF=OF
                Code::Jge_rel32_64 | Code::Jge_rel8_64 => {
                    Expression::eq(Flag::Sign, Flag::Overflow)
                }
                // JL = SF<>OF
                Code::Jl_rel32_64 | Code::Jl_rel8_64 => Expression::neq(Flag::Sign, Flag::Overflow),
                // JLE = ZF=1 OR SF<>OF
                Code::Jle_rel32_64 | Code::Jle_rel8_64 => Expression::any(vec![
                    Expression::cmp(Flag::Zero, 1),
                    Expression::neq(Flag::Sign, Flag::Overflow),
                ]),
                // JNE = ZF=0
                Code::Jne_rel32_64 | Code::Jne_rel8_64 => Expression::cmp(Flag::Zero, 0),
                // JNO = OF=0
                Code::Jno_rel32_64 | Code::Jno_rel8_64 => Expression::cmp(Flag::Overflow, 0),
                // JNP = PF=0
                Code::Jnp_rel32_64 | Code::Jnp_rel8_64 => Expression::cmp(Flag::Parity, 0),
                // JNS = SF=0
                Code::Jns_rel32_64 | Code::Jns_rel8_64 => Expression::cmp(Flag::Sign, 0),
                // JO = OF=1
                Code::Jo_rel32_64 | Code::Jo_rel8_64 => Expression::cmp(Flag::Overflow, 1),
                // JP = PF=1
                Code::Jp_rel32_64 | Code::Jp_rel8_64 => Expression::cmp(Flag::Parity, 1),
                // JS = SF=1
                Code::Js_rel32_64 | Code::Js_rel8_64 => Expression::cmp(Flag::Sign, 1),
                _ => panic!("unsupported code: {code:?}"),
            };

            Some(vec![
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
                Box::new(Branch::when(VMAction::Jump, predicate)),
            ])
        }
    }
}
