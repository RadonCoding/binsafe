pub mod adc;
pub mod add;
pub mod and;
pub mod back;
pub mod bit_scan_reverse;
pub mod bit_test;
pub mod bit_test_complement;
pub mod bit_test_reset;
pub mod bit_test_set;
pub mod branch;
pub mod byte_swap;
pub mod compare_exchange;
pub mod compound;
pub mod cpuid;
pub mod discard;
pub mod div;
pub mod exchange;
pub mod exchange_add;
pub mod insert;
pub mod load_address;
pub mod load_immediate;
pub mod load_memory;
pub mod load_register;
pub mod load_vector;
pub mod load_vector_immediate;
pub mod mul;
pub mod or;
pub mod pack;
pub mod packed_byte_equal;
pub mod packed_byte_mask;
pub mod pop;
pub mod push;
pub mod reciprocal;
pub mod rol;
pub mod ror;
pub mod sar;
pub mod sbb;
pub mod semantic;
pub mod shl;
pub mod shr;
pub mod shuffle;
pub mod store_extend;
pub mod store_memory;
pub mod store_merge;
pub mod store_register;
pub mod sub;
pub mod timestamp;
pub mod trailing_zeros;
pub mod unpack;
pub mod vector_add;
pub mod vector_and;
pub mod vector_and_not;
pub mod vector_div;
pub mod vector_mul;
pub mod vector_or;
pub mod vector_sub;
pub mod vector_xor;
pub mod xor;

use iced_x86::code_asm::{r13, r14, r14d, CodeLabel};

use crate::runtime::{FnDef, Runtime};
use crate::vm::bytecode::{VMCode, VMWidth};
use crate::vm::handlers::semantic::Program;
use crate::vm::utils::bytecode;

pub(crate) fn widths(
    rt: &mut Runtime,
    widths: &[VMWidth],
    mut body: impl FnMut(&mut Runtime, VMWidth),
) {
    if widths.is_empty() {
        body(rt, VMWidth::Lower64);
        return;
    }

    let mut epilogue = rt.asm.create_label();

    bytecode::read_byte_zx(rt, r13, r14d);

    let labels = widths
        .iter()
        .map(|_| rt.asm.create_label())
        .collect::<Vec<CodeLabel>>();

    let cases = widths
        .iter()
        .zip(&labels)
        .map(|(width, label)| (rt.mapper.index(*width) as u8, *label))
        .collect::<Vec<(u8, CodeLabel)>>();

    rt.jumps(r14, cases);

    for (&width, mut label) in widths.iter().zip(labels) {
        rt.asm.set_label(&mut label).unwrap();
        body(rt, width);
        rt.asm.jmp(epilogue).unwrap();
    }

    rt.asm.set_label(&mut epilogue).unwrap();
}

pub(crate) fn handler(op: VMCode) -> FnDef {
    match op {
        VMCode::Branch => FnDef::VmHandlerBranch,
        VMCode::Back => FnDef::VmHandlersBack,
        VMCode::LoadImmediate => FnDef::VmHandlerLoadImmediate,
        VMCode::LoadRegister => FnDef::VmHandlerLoadRegister,
        VMCode::LoadMemory => FnDef::VmHandlerLoadMemory,
        VMCode::LoadAddress => FnDef::VmHandlerLoadAddress,
        VMCode::LoadVector => FnDef::VmHandlerLoadVector,
        VMCode::LoadVectorImmediate => FnDef::VmHandlerLoadVectorImmediate,
        VMCode::StoreRegister => FnDef::VmHandlerStoreRegister,
        VMCode::StoreMemory => FnDef::VmHandlerStoreMemory,
        VMCode::StoreMerge => FnDef::VmHandlerStoreMerge,
        VMCode::StoreExtend => FnDef::VmHandlerStoreExtend,
        VMCode::Add => FnDef::VmHandlerAdd,
        VMCode::Sub => FnDef::VmHandlerSub,
        VMCode::Adc => FnDef::VmHandlerAdc,
        VMCode::Sbb => FnDef::VmHandlerSbb,
        VMCode::And => FnDef::VmHandlerAnd,
        VMCode::Or => FnDef::VmHandlerOr,
        VMCode::Xor => FnDef::VmHandlerXor,
        VMCode::Rol => FnDef::VmHandlerRol,
        VMCode::Ror => FnDef::VmHandlerRor,
        VMCode::Shl => FnDef::VmHandlerShl,
        VMCode::Shr => FnDef::VmHandlerShr,
        VMCode::Sar => FnDef::VmHandlerSar,
        VMCode::Mul => FnDef::VmHandlerMul,
        VMCode::Div => FnDef::VmHandlerDiv,
        VMCode::TrailingZeros => FnDef::VmHandlerTrailingZeros,
        VMCode::BitScanReverse => FnDef::VmHandlerBitScanReverse,
        VMCode::ByteSwap => FnDef::VmHandlerByteSwap,
        VMCode::BitTest => FnDef::VmHandlerBitTest,
        VMCode::BitTestSet => FnDef::VmHandlerBitTestSet,
        VMCode::BitTestReset => FnDef::VmHandlerBitTestReset,
        VMCode::BitTestComplement => FnDef::VmHandlerBitTestComplement,
        VMCode::Push => FnDef::VmHandlerPush,
        VMCode::Pop => FnDef::VmHandlerPop,
        VMCode::Discard => FnDef::VmHandlerDiscard,
        VMCode::Exchange => FnDef::VmHandlerExchange,
        VMCode::ExchangeAdd => FnDef::VmHandlerExchangeAdd,
        VMCode::CompareExchange => FnDef::VmHandlerCompareExchange,
        VMCode::PackedByteMask => FnDef::VmHandlerPackedByteMask,
        VMCode::PackedByteEqual => FnDef::VmHandlerPackedByteEqual,
        VMCode::Shuffle => FnDef::VmHandlerShuffle,
        VMCode::Unpack => FnDef::VmHandlerUnpack,
        VMCode::Pack => FnDef::VmHandlerPack,
        VMCode::Insert => FnDef::VmHandlerInsert,
        VMCode::VectorAnd => FnDef::VmHandlerVectorAnd,
        VMCode::VectorAndNot => FnDef::VmHandlerVectorAndNot,
        VMCode::VectorOr => FnDef::VmHandlerVectorOr,
        VMCode::VectorXor => FnDef::VmHandlerVectorXor,
        VMCode::VectorAdd => FnDef::VmHandlerVectorAdd,
        VMCode::VectorSub => FnDef::VmHandlerVectorSub,
        VMCode::VectorMul => FnDef::VmHandlerVectorMul,
        VMCode::VectorDiv => FnDef::VmHandlerVectorDiv,
        VMCode::Timestamp => FnDef::VmHandlerTimestamp,
        VMCode::Cpuid => FnDef::VmHandlerCpuid,
        VMCode::Reciprocal => FnDef::VmHandlerReciprocal,
        VMCode::Compound => FnDef::VmHandlerCompound,
    }
}

pub(super) fn operation(rt: &mut Runtime, op: VMCode) -> Option<Program> {
    Some(match op {
        VMCode::Branch => branch::operation(rt),
        VMCode::Back => back::operation(rt),
        VMCode::LoadImmediate => load_immediate::operation(rt),
        VMCode::LoadRegister => load_register::operation(),
        VMCode::LoadMemory => load_memory::operation(),
        VMCode::LoadAddress => load_address::operation(rt),
        VMCode::LoadVector => load_vector::operation(),
        VMCode::LoadVectorImmediate => load_vector_immediate::operation(rt),
        VMCode::StoreRegister => store_register::operation(),
        VMCode::StoreMemory => store_memory::operation(),
        VMCode::StoreMerge => store_merge::operation(),
        VMCode::StoreExtend => store_extend::operation(),
        VMCode::Add => add::operation(),
        VMCode::Sub => sub::operation(),
        VMCode::Adc => adc::operation(),
        VMCode::Sbb => sbb::operation(),
        VMCode::And => and::operation(),
        VMCode::Or => or::operation(),
        VMCode::Xor => xor::operation(),
        VMCode::Rol => rol::operation(),
        VMCode::Ror => ror::operation(),
        VMCode::Shl => shl::operation(),
        VMCode::Shr => shr::operation(),
        VMCode::Sar => sar::operation(),
        VMCode::Mul => mul::operation(),
        VMCode::Div => div::operation(),
        VMCode::TrailingZeros => trailing_zeros::operation(),
        VMCode::BitScanReverse => bit_scan_reverse::operation(),
        VMCode::ByteSwap => byte_swap::operation(),
        VMCode::BitTest => bit_test::operation(),
        VMCode::BitTestSet => bit_test_set::operation(),
        VMCode::BitTestReset => bit_test_reset::operation(),
        VMCode::BitTestComplement => bit_test_complement::operation(),
        VMCode::Push => push::operation(rt),
        VMCode::Pop => pop::operation(rt),
        VMCode::Discard => discard::operation(),
        VMCode::Exchange => exchange::operation(),
        VMCode::ExchangeAdd => exchange_add::operation(),
        VMCode::CompareExchange => compare_exchange::operation(),
        VMCode::PackedByteMask => packed_byte_mask::operation(),
        VMCode::PackedByteEqual => packed_byte_equal::operation(),
        VMCode::Shuffle => shuffle::operation(),
        VMCode::Unpack => unpack::operation(),
        VMCode::Pack => pack::operation(),
        VMCode::Insert => insert::operation(),
        VMCode::VectorAnd => vector_and::operation(),
        VMCode::VectorAndNot => vector_and_not::operation(),
        VMCode::VectorOr => vector_or::operation(),
        VMCode::VectorXor => vector_xor::operation(),
        VMCode::VectorAdd => vector_add::operation(),
        VMCode::VectorSub => vector_sub::operation(),
        VMCode::VectorMul => vector_mul::operation(),
        VMCode::VectorDiv => vector_div::operation(),
        VMCode::Timestamp => timestamp::operation(),
        VMCode::Cpuid => cpuid::operation(),
        VMCode::Reciprocal => reciprocal::operation(),
        VMCode::Compound => compound::operation(rt),
    })
}
