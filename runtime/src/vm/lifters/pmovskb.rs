use iced_x86::Instruction;

use crate::vm::bytecode::{VMRegister, VMVector, VMWidth};
use crate::vm::encoders::{
    load_vector::LoadVector, packed_byte_mask::PackedByteMask, store_register::StoreRegister,
    Encode,
};

pub fn encode(instruction: &Instruction) -> Option<Vec<Box<dyn Encode>>> {
    let destination_register = VMRegister::from(instruction.op0_register());
    let source_vector = VMVector::from(instruction.op1_register());

    Some(vec![
        Box::new(LoadVector {
            width: VMWidth::Lower128,
            source: source_vector,
            keys: Default::default(),
        }),
        Box::new(PackedByteMask {
            width: VMWidth::Lower128,
            keys: Default::default(),
        }),
        Box::new(StoreRegister {
            width: VMWidth::Lower32,
            destination: destination_register,
            keys: Default::default(),
        }),
    ])
}
