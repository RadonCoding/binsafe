use iced_x86::{Instruction, Mnemonic};

use crate::vm::encoders::{
    bit_test::BitTest, bit_test_complement::BitTestComplement, bit_test_reset::BitTestReset,
    bit_test_set::BitTestSet, Encode,
};
use crate::vm::lifters::arithmetic::{self, Tail};

pub fn encode(instruction: &Instruction) -> Option<Vec<Box<dyn Encode>>> {
    match instruction.mnemonic() {
        Mnemonic::Bt => arithmetic::binary(
            instruction,
            |width| BitTest {
                keys: Default::default(),
                width,
            },
            Tail::Discard,
        ),
        Mnemonic::Bts => arithmetic::binary(
            instruction,
            |width| BitTestSet {
                keys: Default::default(),
                width,
            },
            Tail::Writeback,
        ),
        Mnemonic::Btr => arithmetic::binary(
            instruction,
            |width| BitTestReset {
                keys: Default::default(),
                width,
            },
            Tail::Writeback,
        ),
        Mnemonic::Btc => arithmetic::binary(
            instruction,
            |width| BitTestComplement {
                keys: Default::default(),
                width,
            },
            Tail::Writeback,
        ),
        mnemonic => panic!("unsupported mnemonic: {mnemonic:?}"),
    }
}
