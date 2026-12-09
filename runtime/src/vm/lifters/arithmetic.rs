use iced_x86::{Instruction, Mnemonic, OpKind};

use crate::vm::bytecode::{VMInterleave, VMMemory, VMPrecision, VMRegister, VMVector, VMWidth};
use crate::vm::encoders::vector_div::VectorDiv;
use crate::vm::encoders::vector_mul::VectorMul;
use crate::vm::encoders::{
    adc::Adc, add::Add, and::And, discard::Discard, load_address::LoadAddress,
    load_immediate::LoadImmediate, load_memory::LoadMemory, load_register::LoadRegister,
    load_vector::LoadVector, or::Or, pack::Pack, rol::Rol, ror::Ror, sar::Sar, sbb::Sbb, shl::Shl,
    shr::Shr, shuffle::Shuffle, store_memory::StoreMemory,
    store_register::StoreRegister, sub::Sub, unpack::Unpack,
    vector_add::VectorAdd, vector_and::VectorAnd, vector_and_not::VectorAndNot,
    vector_or::VectorOr, vector_sub::VectorSub, vector_xor::VectorXor, xor::Xor, Encode,
};
use crate::vm::lifters::{operation_width, source, store};

pub(super) enum Tail {
    Writeback,
    Discard,
}

pub fn encode(instruction: &Instruction) -> Option<Vec<Box<dyn Encode>>> {
    match instruction.mnemonic() {
        Mnemonic::Add => binary(
            instruction,
            |width| Add {
                keys: Default::default(),
                width,
            },
            Tail::Writeback,
        ),
        Mnemonic::Sub => binary(
            instruction,
            |width| Sub {
                keys: Default::default(),
                width,
            },
            Tail::Writeback,
        ),
        Mnemonic::Adc => binary(
            instruction,
            |width| Adc {
                keys: Default::default(),
                width,
            },
            Tail::Writeback,
        ),
        Mnemonic::Sbb => binary(
            instruction,
            |width| Sbb {
                keys: Default::default(),
                width,
            },
            Tail::Writeback,
        ),
        Mnemonic::Shl => binary(
            instruction,
            |width| Shl {
                keys: Default::default(),
                width,
            },
            Tail::Writeback,
        ),
        Mnemonic::Shr => binary(
            instruction,
            |width| Shr {
                keys: Default::default(),
                width,
            },
            Tail::Writeback,
        ),
        Mnemonic::Sar => binary(
            instruction,
            |width| Sar {
                keys: Default::default(),
                width,
            },
            Tail::Writeback,
        ),
        Mnemonic::Rol => binary(
            instruction,
            |width| Rol {
                keys: Default::default(),
                width,
            },
            Tail::Writeback,
        ),
        Mnemonic::Ror => binary(
            instruction,
            |width| Ror {
                keys: Default::default(),
                width,
            },
            Tail::Writeback,
        ),
        Mnemonic::Cmp => binary(
            instruction,
            |width| Sub {
                keys: Default::default(),
                width,
            },
            Tail::Discard,
        ),
        Mnemonic::Test => binary(
            instruction,
            |width| And {
                keys: Default::default(),
                width,
            },
            Tail::Discard,
        ),
        Mnemonic::And => binary(
            instruction,
            |width| And {
                keys: Default::default(),
                width,
            },
            Tail::Writeback,
        ),
        Mnemonic::Or => binary(
            instruction,
            |width| Or {
                keys: Default::default(),
                width,
            },
            Tail::Writeback,
        ),
        Mnemonic::Xor => binary(
            instruction,
            |width| Xor {
                keys: Default::default(),
                width,
            },
            Tail::Writeback,
        ),

        Mnemonic::Inc => unary(instruction, 1, false, false, |width| Add {
            width,
            keys: Default::default(),
        }),
        Mnemonic::Dec => unary(instruction, 1, false, false, |width| Sub {
            width,
            keys: Default::default(),
        }),
        Mnemonic::Neg => unary(instruction, 0, true, false, |width| Sub {
            width,
            keys: Default::default(),
        }),
        Mnemonic::Not => unary(instruction, u64::MAX, false, true, |width| Xor {
            width,
            keys: Default::default(),
        }),

        Mnemonic::Pand | Mnemonic::Andps | Mnemonic::Andpd | Mnemonic::Vandps => {
            vector(instruction, |width| VectorAnd {
                keys: Default::default(),
                width,
            })
        }
        Mnemonic::Por | Mnemonic::Orps | Mnemonic::Orpd => vector(instruction, |width| VectorOr {
            keys: Default::default(),
            width,
        }),
        Mnemonic::Pxor | Mnemonic::Xorps | Mnemonic::Xorpd | Mnemonic::Vpxor | Mnemonic::Vxorps => {
            vector(instruction, |width| VectorXor {
                keys: Default::default(),
                width,
            })
        }
        Mnemonic::Pshufb | Mnemonic::Vpshufb => vector(instruction, |width| Shuffle {
            width,
            keys: Default::default(),
        }),

        Mnemonic::Punpcklbw | Mnemonic::Vpunpcklbw => vector(instruction, |width| Unpack {
            width,
            element: VMWidth::Lower8,
            side: VMInterleave::Low,
            keys: Default::default(),
        }),
        Mnemonic::Punpckhbw | Mnemonic::Vpunpckhbw => vector(instruction, |width| Unpack {
            width,
            element: VMWidth::Lower8,
            side: VMInterleave::High,
            keys: Default::default(),
        }),
        Mnemonic::Punpcklwd | Mnemonic::Vpunpcklwd => vector(instruction, |width| Unpack {
            width,
            element: VMWidth::Lower16,
            side: VMInterleave::Low,
            keys: Default::default(),
        }),
        Mnemonic::Punpckhwd | Mnemonic::Vpunpckhwd => vector(instruction, |width| Unpack {
            width,
            element: VMWidth::Lower16,
            side: VMInterleave::High,
            keys: Default::default(),
        }),
        Mnemonic::Punpckldq | Mnemonic::Vpunpckldq => vector(instruction, |width| Unpack {
            width,
            element: VMWidth::Lower32,
            side: VMInterleave::Low,
            keys: Default::default(),
        }),
        Mnemonic::Punpckhdq | Mnemonic::Vpunpckhdq => vector(instruction, |width| Unpack {
            width,
            element: VMWidth::Lower32,
            side: VMInterleave::High,
            keys: Default::default(),
        }),
        Mnemonic::Punpcklqdq | Mnemonic::Vpunpcklqdq => vector(instruction, |width| Unpack {
            width,
            element: VMWidth::Lower64,
            side: VMInterleave::Low,
            keys: Default::default(),
        }),
        Mnemonic::Punpckhqdq | Mnemonic::Vpunpckhqdq => vector(instruction, |width| Unpack {
            width,
            element: VMWidth::Lower64,
            side: VMInterleave::High,
            keys: Default::default(),
        }),

        Mnemonic::Packsswb | Mnemonic::Vpacksswb => vector(instruction, |width| Pack {
            width,
            element: VMWidth::SLower16,
            keys: Default::default(),
        }),
        Mnemonic::Packuswb | Mnemonic::Vpackuswb => vector(instruction, |width| Pack {
            width,
            element: VMWidth::Lower16,
            keys: Default::default(),
        }),
        Mnemonic::Packssdw | Mnemonic::Vpackssdw => vector(instruction, |width| Pack {
            width,
            element: VMWidth::SLower32,
            keys: Default::default(),
        }),
        Mnemonic::Packusdw | Mnemonic::Vpackusdw => vector(instruction, |width| Pack {
            width,
            element: VMWidth::Lower32,
            keys: Default::default(),
        }),

        Mnemonic::Pandn | Mnemonic::Andnps | Mnemonic::Andnpd => {
            vector(instruction, |width| VectorAndNot {
                keys: Default::default(),
                width,
            })
        }

        Mnemonic::Paddb => vector(instruction, |width| VectorAdd {
            width,
            stride: VMWidth::Lower8,
            precision: VMPrecision::Integer,
            keys: Default::default(),
        }),
        Mnemonic::Paddw => vector(instruction, |width| VectorAdd {
            width,
            stride: VMWidth::Lower16,
            precision: VMPrecision::Integer,
            keys: Default::default(),
        }),
        Mnemonic::Paddd => vector(instruction, |width| VectorAdd {
            width,
            stride: VMWidth::Lower32,
            precision: VMPrecision::Integer,
            keys: Default::default(),
        }),
        Mnemonic::Addps | Mnemonic::Vaddps => vector(instruction, |width| VectorAdd {
            width,
            stride: VMWidth::Lower32,
            precision: VMPrecision::Float,
            keys: Default::default(),
        }),
        Mnemonic::Paddq => vector(instruction, |width| VectorAdd {
            width,
            stride: VMWidth::Lower64,
            precision: VMPrecision::Integer,
            keys: Default::default(),
        }),
        Mnemonic::Addpd | Mnemonic::Vaddpd => vector(instruction, |width| VectorAdd {
            width,
            stride: VMWidth::Lower64,
            precision: VMPrecision::Float,
            keys: Default::default(),
        }),

        Mnemonic::Psubb => vector(instruction, |width| VectorSub {
            width,
            stride: VMWidth::Lower8,
            precision: VMPrecision::Integer,
            keys: Default::default(),
        }),
        Mnemonic::Psubw => vector(instruction, |width| VectorSub {
            width,
            stride: VMWidth::Lower16,
            precision: VMPrecision::Integer,
            keys: Default::default(),
        }),
        Mnemonic::Psubd => vector(instruction, |width| VectorSub {
            width,
            stride: VMWidth::Lower32,
            precision: VMPrecision::Integer,
            keys: Default::default(),
        }),
        Mnemonic::Subps | Mnemonic::Vsubps => vector(instruction, |width| VectorSub {
            width,
            stride: VMWidth::Lower32,
            precision: VMPrecision::Float,
            keys: Default::default(),
        }),
        Mnemonic::Psubq => vector(instruction, |width| VectorSub {
            width,
            stride: VMWidth::Lower64,
            precision: VMPrecision::Integer,
            keys: Default::default(),
        }),
        Mnemonic::Subpd | Mnemonic::Vsubpd => vector(instruction, |width| VectorSub {
            width,
            stride: VMWidth::Lower64,
            precision: VMPrecision::Float,
            keys: Default::default(),
        }),

        Mnemonic::Pmulld | Mnemonic::Vpmulld => vector(instruction, |width| VectorMul {
            width,
            stride: VMWidth::Lower32,
            precision: VMPrecision::Integer,
            keys: Default::default(),
        }),
        Mnemonic::Pmullw | Mnemonic::Vpmullw => vector(instruction, |width| VectorMul {
            width,
            stride: VMWidth::Lower16,
            precision: VMPrecision::Integer,
            keys: Default::default(),
        }),
        Mnemonic::Pmulhw | Mnemonic::Vpmulhw => vector(instruction, |width| VectorMul {
            width,
            stride: VMWidth::Higher16,
            precision: VMPrecision::Integer,
            keys: Default::default(),
        }),
        Mnemonic::Mulps | Mnemonic::Vmulps => vector(instruction, |width| VectorMul {
            width,
            stride: VMWidth::Lower32,
            precision: VMPrecision::Float,
            keys: Default::default(),
        }),
        Mnemonic::Mulpd | Mnemonic::Vmulpd => vector(instruction, |width| VectorMul {
            width,
            stride: VMWidth::Lower64,
            precision: VMPrecision::Float,
            keys: Default::default(),
        }),

        Mnemonic::Divps | Mnemonic::Vdivps => vector(instruction, |width| VectorDiv {
            width,
            stride: VMWidth::Lower32,
            keys: Default::default(),
        }),
        Mnemonic::Divpd | Mnemonic::Vdivpd => vector(instruction, |width| VectorDiv {
            width,
            stride: VMWidth::Lower64,
            keys: Default::default(),
        }),

        mnemonic => panic!("unsupported mnemonic: {mnemonic:?}"),
    }
}

pub(super) fn binary<O: Encode + 'static>(
    instruction: &Instruction,
    make: impl Fn(VMWidth) -> O,
    tail: Tail,
) -> Option<Vec<Box<dyn Encode>>> {
    let mut operations = Vec::<Box<dyn Encode>>::new();

    let width = operation_width(instruction, 0);

    source(&mut operations, instruction, 0, width).unwrap();
    source(&mut operations, instruction, 1, width).unwrap();

    operations.push(Box::new(make(width)));

    match tail {
        Tail::Writeback => match instruction.op0_kind() {
            OpKind::Register => {
                operations.push(Box::new(StoreRegister {
                    width,
                    destination: VMRegister::from(instruction.op0_register()),
                    keys: Default::default(),
                }));
            }
            OpKind::Memory => {
                operations.push(Box::new(LoadAddress {
                    source: VMMemory::from(instruction),
                    keys: Default::default(),
                }));
                operations.push(Box::new(StoreMemory {
                    keys: Default::default(),
                    width,
                }));
            }
            _ => unreachable!(),
        },
        Tail::Discard => {
            operations.push(Box::new(Discard::new()));
        }
    }
    Some(operations)
}

fn unary<O: Encode + 'static>(
    instruction: &Instruction,
    immediate: u64,
    reverse: bool,
    preserve: bool,
    make: impl Fn(VMWidth) -> O,
) -> Option<Vec<Box<dyn Encode>>> {
    let mut operations = Vec::<Box<dyn Encode>>::new();

    let width = operation_width(instruction, 0);

    if preserve {
        operations.push(Box::new(LoadRegister {
            width: VMWidth::Lower64,
            source: VMRegister::Flags,
            keys: Default::default(),
        }));
    }

    if reverse {
        operations.push(Box::new(LoadImmediate {
            width,
            source: immediate.to_le_bytes()[..width.size()].to_vec(),
            keys: Default::default(),
        }));
        source(&mut operations, instruction, 0, width);
    } else {
        source(&mut operations, instruction, 0, width);
        operations.push(Box::new(LoadImmediate {
            width,
            source: immediate.to_le_bytes()[..width.size()].to_vec(),
            keys: Default::default(),
        }));
    }

    operations.push(Box::new(make(width)));

    match instruction.op0_kind() {
        OpKind::Register => {
            let destination_register = VMRegister::from(instruction.op0_register());
            operations.push(Box::new(StoreRegister {
                width,
                destination: destination_register,
                keys: Default::default(),
            }));
        }
        OpKind::Memory => {
            operations.push(Box::new(LoadAddress {
                source: VMMemory::from(instruction),
                keys: Default::default(),
            }));
            operations.push(Box::new(StoreMemory {
                keys: Default::default(),
                width,
            }));
        }
        _ => unreachable!(),
    }

    if preserve {
        operations.push(Box::new(StoreRegister {
            width: VMWidth::Lower64,
            destination: VMRegister::Flags,
            keys: Default::default(),
        }));
    }

    Some(operations)
}

fn vector<O: Encode + 'static>(
    instruction: &Instruction,
    make: impl Fn(VMWidth) -> O,
) -> Option<Vec<Box<dyn Encode>>> {
    let mut operations = Vec::<Box<dyn Encode>>::new();

    let destination = VMVector::from(instruction.op0_register());

    let width = if instruction.op0_register().is_ymm() {
        VMWidth::Lower256
    } else {
        VMWidth::Lower128
    };

    let (first, second) = if instruction.op_count() == 3 {
        (1, 2)
    } else {
        (0, 1)
    };

    for &index in &[first, second] {
        match instruction.op_kind(index) {
            OpKind::Register => {
                operations.push(Box::new(LoadVector {
                    width,
                    source: VMVector::from(instruction.op_register(index)),
                    keys: Default::default(),
                }));
            }
            OpKind::Memory => {
                operations.push(Box::new(LoadAddress {
                    source: VMMemory::from(instruction),
                    keys: Default::default(),
                }));
                operations.push(Box::new(LoadMemory {
                    keys: Default::default(),
                    width,
                }));
            }
            _ => unreachable!(),
        }
    }

    operations.push(Box::new(make(width)));

    store(&mut operations, instruction, destination, width);

    Some(operations)
}
