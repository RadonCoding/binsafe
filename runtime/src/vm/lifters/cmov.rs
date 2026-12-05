use iced_x86::{Code, Instruction};

use crate::vm::bytecode::{Flag, VMCondition, VMLogic};
use crate::vm::encoders::block::Block;
use crate::vm::encoders::Encode;
use crate::vm::lifters::transfer;

pub fn encode(
    mapper: &mut crate::mapper::Mapper,
    instruction: &Instruction,
) -> Option<Vec<Box<dyn Encode>>> {
    let code = instruction.code();

    let (logic, conditions) = match code {
        Code::Cmove_r16_rm16 | Code::Cmove_r32_rm32 | Code::Cmove_r64_rm64 => {
            (VMLogic::SAND, vec![VMCondition::cmp(mapper, Flag::Zero, 0)])
        }
        Code::Cmovne_r16_rm16 | Code::Cmovne_r32_rm32 | Code::Cmovne_r64_rm64 => {
            (VMLogic::SAND, vec![VMCondition::cmp(mapper, Flag::Zero, 1)])
        }
        Code::Cmova_r16_rm16 | Code::Cmova_r32_rm32 | Code::Cmova_r64_rm64 => (
            VMLogic::SOR,
            vec![
                VMCondition::cmp(mapper, Flag::Carry, 1),
                VMCondition::cmp(mapper, Flag::Zero, 1),
            ],
        ),
        Code::Cmovae_r16_rm16 | Code::Cmovae_r32_rm32 | Code::Cmovae_r64_rm64 => (
            VMLogic::SAND,
            vec![VMCondition::cmp(mapper, Flag::Carry, 1)],
        ),
        Code::Cmovb_r16_rm16 | Code::Cmovb_r32_rm32 | Code::Cmovb_r64_rm64 => (
            VMLogic::SAND,
            vec![VMCondition::cmp(mapper, Flag::Carry, 0)],
        ),
        Code::Cmovbe_r16_rm16 | Code::Cmovbe_r32_rm32 | Code::Cmovbe_r64_rm64 => (
            VMLogic::SAND,
            vec![
                VMCondition::cmp(mapper, Flag::Carry, 0),
                VMCondition::cmp(mapper, Flag::Zero, 0),
            ],
        ),
        Code::Cmovg_r16_rm16 | Code::Cmovg_r32_rm32 | Code::Cmovg_r64_rm64 => (
            VMLogic::SOR,
            vec![
                VMCondition::cmp(mapper, Flag::Zero, 1),
                VMCondition::neq(mapper, Flag::Sign, Flag::Overflow),
            ],
        ),
        Code::Cmovge_r16_rm16 | Code::Cmovge_r32_rm32 | Code::Cmovge_r64_rm64 => (
            VMLogic::SAND,
            vec![VMCondition::neq(mapper, Flag::Sign, Flag::Overflow)],
        ),
        Code::Cmovl_r16_rm16 | Code::Cmovl_r32_rm32 | Code::Cmovl_r64_rm64 => (
            VMLogic::SAND,
            vec![VMCondition::eq(mapper, Flag::Sign, Flag::Overflow)],
        ),
        Code::Cmovle_r16_rm16 | Code::Cmovle_r32_rm32 | Code::Cmovle_r64_rm64 => (
            VMLogic::SAND,
            vec![
                VMCondition::cmp(mapper, Flag::Zero, 0),
                VMCondition::eq(mapper, Flag::Sign, Flag::Overflow),
            ],
        ),
        Code::Cmovno_r16_rm16 | Code::Cmovno_r32_rm32 | Code::Cmovno_r64_rm64 => (
            VMLogic::SAND,
            vec![VMCondition::cmp(mapper, Flag::Overflow, 1)],
        ),
        Code::Cmovnp_r16_rm16 | Code::Cmovnp_r32_rm32 | Code::Cmovnp_r64_rm64 => (
            VMLogic::SAND,
            vec![VMCondition::cmp(mapper, Flag::Parity, 1)],
        ),
        Code::Cmovns_r16_rm16 | Code::Cmovns_r32_rm32 | Code::Cmovns_r64_rm64 => {
            (VMLogic::SAND, vec![VMCondition::cmp(mapper, Flag::Sign, 1)])
        }
        Code::Cmovo_r16_rm16 | Code::Cmovo_r32_rm32 | Code::Cmovo_r64_rm64 => (
            VMLogic::SAND,
            vec![VMCondition::cmp(mapper, Flag::Overflow, 0)],
        ),
        Code::Cmovp_r16_rm16 | Code::Cmovp_r32_rm32 | Code::Cmovp_r64_rm64 => (
            VMLogic::SAND,
            vec![VMCondition::cmp(mapper, Flag::Parity, 0)],
        ),
        Code::Cmovs_r16_rm16 | Code::Cmovs_r32_rm32 | Code::Cmovs_r64_rm64 => {
            (VMLogic::SAND, vec![VMCondition::cmp(mapper, Flag::Sign, 0)])
        }
        _ => panic!("unsupported code: {:?}", instruction.code()),
    };

    let body = transfer::encode(instruction)?;

    let mut encoded = Vec::new();

    if instruction.op0_register().is_gpr32() {
        let mut zero_extend = Instruction::default();
        zero_extend.set_code(Code::Mov_rm32_r32);
        zero_extend.set_op_register(0, instruction.op0_register());
        zero_extend.set_op_register(1, instruction.op0_register());
        encoded.extend(transfer::encode(&zero_extend)?);
    }

    encoded.push(Box::new(Block::skip(logic, conditions, body)));

    Some(encoded)
}
