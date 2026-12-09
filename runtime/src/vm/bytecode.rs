use crate::mapper::mapped;
use crate::mapper::Mapper;
use crate::runtime::Runtime;
use crate::vm::encoders::Encode;
use crate::vm::lifters::{
    arithmetic, branch, bsr, bswap, bt, cmov, cmpxchg, convert, cpuid, divide, extend, insert,
    integer, lea, multiply, pcmpeqb, pmovskb, rdtsc, reciprocal, scalar, set, shuffle, stack,
    transfer, tzcnt, xadd, xchg,
};
use crate::vm::snapshot::Snapshots;
use crate::vm::transform::entangle::Entangle;
use crate::vm::transform::fuse::Fuse;
use crate::vm::transform::immediate::{ImmediatePost, ImmediatePre, Schedule};
use crate::vm::transform::mutation::Mutation;
use crate::vm::transform::peephole::Peephole;
use crate::vm::transform::permute::Permute;
use crate::vm::transform::scramble::Scramble;
use crate::vm::transform::Transform;
use core::panic;
use iced_x86::{Instruction, Mnemonic, Register};
use rand::RngCore;
use std::any::Any;
use std::cell::RefCell;
use std::rc::Rc;

mapped! {
    VMCode {
        Branch,
        Back,
        // Load
        LoadImmediate,
        LoadRegister,
        LoadMemory,
        LoadAddress,
        LoadVector,
        LoadVectorImmediate,
        // Store
        StoreRegister,
        StoreMemory,
        StoreMerge,
        StoreExtend,
        // Arithmetic
        Add,
        Sub,
        Adc,
        Sbb,
        And,
        Or,
        Xor,
        Rol,
        Ror,
        Shl,
        Shr,
        Sar,
        Mul,
        Div,
        TrailingZeros,
        BitScanReverse,
        ByteSwap,
        BitTest,
        BitTestSet,
        BitTestReset,
        BitTestComplement,
        // Stack
        Push,
        Pop,
        Discard,
        // Atomic
        Exchange,
        ExchangeAdd,
        CompareExchange,
        // Vector
        PackedByteMask,
        PackedByteEqual,
        Shuffle,
        Unpack,
        Pack,
        Insert,
        VectorAnd,
        VectorAndNot,
        VectorOr,
        VectorXor,
        VectorAdd,
        VectorSub,
        VectorMul,
        VectorDiv,
        // Special
        Timestamp,
        Cpuid,
        Reciprocal,
        Compound
    }
}

mapped! {
    Flag {
        Carry,      // CF
        Reserved1,  //
        Parity,     // PF
        Auxiliary,  // AF
        Zero,       // ZF
        Sign,       // SF
        Trap,       // TF
        Interrupt,  // IF
        Direction,  // DF
        Overflow,   // OF
    }
}

impl Flag {
    pub(super) fn native(self) -> i32 {
        match self {
            Flag::Carry => 0,
            Flag::Reserved1 => 1,
            Flag::Parity => 2,
            Flag::Auxiliary => 4,
            Flag::Zero => 6,
            Flag::Sign => 7,
            Flag::Trap => 8,
            Flag::Interrupt => 9,
            Flag::Direction => 10,
            Flag::Overflow => 11,
        }
    }

    pub fn bit32(self) -> u32 {
        1u32 << self.native()
    }

    pub fn bit64(self) -> u64 {
        self.bit32() as u64
    }
}

mapped! {
    VMRegister {
        None,

        Rax,
        Rcx,
        Rdx,
        Rbx,
        Rsp,
        Rbp,
        Rsi,
        Rdi,
        R8,
        R9,
        R10,
        R11,
        R12,
        R13,
        R14,
        R15,
        Flags,

        Vt0, // Current Timestamp
        Vt1, // Cached Timestamp

        Vg0, // General Purpose

        Vp0, // Persistent Purpose
        Vp1, // Persistent Purpose

        VShadow, // Shadow Context

        NEntry, // Native Entry
        NBranch, // Native Branch
        NExit, // Native Exit

        BPointer, // Block Pointer
        BLength, // Block Length
        BResume, // Block End

        VImage, // Image Base

        VImmAdd, // Immediate Addend
        VImmMul, // Immediate Multiplier

        VStack, // Virtual Stack
        VScratch, // Virtual Scratch
        VVector, // Virtual Vectors
    }
}

impl From<Register> for VMRegister {
    fn from(register: Register) -> Self {
        match register {
            Register::None => Self::None,
            Register::RAX | Register::EAX | Register::AX | Register::AL | Register::AH => Self::Rax,
            Register::RCX | Register::ECX | Register::CX | Register::CL | Register::CH => Self::Rcx,
            Register::RDX | Register::EDX | Register::DX | Register::DL | Register::DH => Self::Rdx,
            Register::RBX | Register::EBX | Register::BX | Register::BL | Register::BH => Self::Rbx,
            Register::RSP | Register::ESP | Register::SP | Register::SPL => Self::Rsp,
            Register::RBP | Register::EBP | Register::BP | Register::BPL => Self::Rbp,
            Register::RSI | Register::ESI | Register::SI | Register::SIL => Self::Rsi,
            Register::RDI | Register::EDI | Register::DI | Register::DIL => Self::Rdi,
            Register::R8 | Register::R8D | Register::R8W | Register::R8L => Self::R8,
            Register::R9 | Register::R9D | Register::R9W | Register::R9L => Self::R9,
            Register::R10 | Register::R10D | Register::R10W | Register::R10L => Self::R10,
            Register::R11 | Register::R11D | Register::R11W | Register::R11L => Self::R11,
            Register::R12 | Register::R12D | Register::R12W | Register::R12L => Self::R12,
            Register::R13 | Register::R13D | Register::R13W | Register::R13L => Self::R13,
            Register::R14 | Register::R14D | Register::R14W | Register::R14L => Self::R14,
            Register::R15 | Register::R15D | Register::R15W | Register::R15L => Self::R15,
            Register::RIP => Self::VImage,
            _ => panic!("unsupported register: {register:?}"),
        }
    }
}

mapped! {
    VMVector {
        Ymm0,
        Ymm1,
        Ymm2,
        Ymm3,
        Ymm4,
        Ymm5,
        Ymm6,
        Ymm7,
        Ymm8,
        Ymm9,
        Ymm10,
        Ymm11,
        Ymm12,
        Ymm13,
        Ymm14,
        Ymm15
    }
}

impl From<Register> for VMVector {
    fn from(register: Register) -> Self {
        match register {
            Register::XMM0 | Register::YMM0 => Self::Ymm0,
            Register::XMM1 | Register::YMM1 => Self::Ymm1,
            Register::XMM2 | Register::YMM2 => Self::Ymm2,
            Register::XMM3 | Register::YMM3 => Self::Ymm3,
            Register::XMM4 | Register::YMM4 => Self::Ymm4,
            Register::XMM5 | Register::YMM5 => Self::Ymm5,
            Register::XMM6 | Register::YMM6 => Self::Ymm6,
            Register::XMM7 | Register::YMM7 => Self::Ymm7,
            Register::XMM8 | Register::YMM8 => Self::Ymm8,
            Register::XMM9 | Register::YMM9 => Self::Ymm9,
            Register::XMM10 | Register::YMM10 => Self::Ymm10,
            Register::XMM11 | Register::YMM11 => Self::Ymm11,
            Register::XMM12 | Register::YMM12 => Self::Ymm12,
            Register::XMM13 | Register::YMM13 => Self::Ymm13,
            Register::XMM14 | Register::YMM14 => Self::Ymm14,
            Register::XMM15 | Register::YMM15 => Self::Ymm15,
            _ => panic!("unsupported register: {register:?}"),
        }
    }
}

mapped! {
    VMPrecision {
        Integer,
        Float,
    }
}

mapped! {
    VMInterleave {
        Low,
        High,
    }
}

mapped! {
    VMWidth {
        Lower8,
        Higher8,
        Lower16,
        Higher16,
        Lower32,
        Lower64,
        Lower128,
        Lower256,
        SLower8,
        SLower16,
        SLower32,
        SLower64,
    }
}

impl VMWidth {
    pub(super) fn size(self) -> usize {
        match self {
            VMWidth::Lower8 | VMWidth::Higher8 | VMWidth::SLower8 => 1,
            VMWidth::Lower16 | VMWidth::Higher16 | VMWidth::SLower16 => 2,
            VMWidth::Lower32 | VMWidth::SLower32 => 4,
            VMWidth::Lower64 | VMWidth::SLower64 => 8,
            VMWidth::Lower128 => 16,
            VMWidth::Lower256 => 32,
        }
    }

    pub(super) fn signed(self) -> Self {
        match self {
            VMWidth::Lower8 | VMWidth::Higher8 | VMWidth::SLower8 => VMWidth::SLower8,
            VMWidth::Lower16 | VMWidth::SLower16 => VMWidth::SLower16,
            VMWidth::Lower32 | VMWidth::SLower32 => VMWidth::SLower32,
            VMWidth::Lower64 | VMWidth::SLower64 => VMWidth::SLower64,
            _ => unreachable!(),
        }
    }

    pub(crate) fn mask(self) -> u64 {
        let bits = (self.size() * 8).min(64);

        if bits == 64 {
            u64::MAX
        } else {
            (1u64 << bits) - 1
        }
    }
}

impl From<Register> for VMWidth {
    fn from(register: Register) -> Self {
        match register {
            register
                if (register >= Register::AL && register <= Register::BL)
                    || (register >= Register::SPL && register <= Register::R15L) =>
            {
                Self::Lower8
            }
            register if (register >= Register::AH && register <= Register::BH) => Self::Higher8,
            register if (register >= Register::AX && register <= Register::R15W) => Self::Lower16,
            register
                if (register >= Register::EAX && register <= Register::R15D)
                    || register == Register::EIP =>
            {
                Self::Lower32
            }
            register
                if (register >= Register::RAX && register <= Register::R15)
                    || register == Register::RIP =>
            {
                Self::Lower64
            }
            register if register >= Register::XMM0 && register <= Register::XMM31 => Self::Lower128,
            register if register >= Register::YMM0 && register <= Register::YMM31 => Self::Lower256,
            _ => panic!("unsupported register: {register:?}"),
        }
    }
}

mapped! {
    VMSegment {
        None,
        Gs,
    }
}

impl From<Register> for VMSegment {
    fn from(reg: Register) -> Self {
        match reg {
            Register::None => Self::None,
            Register::GS => Self::Gs,
            _ => panic!("unsupported segment: {reg:?}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VMMemory {
    pub base: VMRegister,
    pub index: VMRegister,
    pub scale: u8,
    pub displacement: i32,
    pub segment: VMSegment,
}

impl Encode for VMMemory {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }

    fn code(&self) -> Option<VMCode> {
        None
    }

    fn encode(&self, rt: &mut Runtime) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.push(rt.mapper.index(self.base));
        bytes.push(rt.mapper.index(self.index));
        bytes.push(self.scale);
        bytes.extend_from_slice(&self.displacement.to_le_bytes());
        bytes.push(rt.mapper.index(self.segment));
        bytes
    }
}

impl From<&Instruction> for VMMemory {
    fn from(instruction: &Instruction) -> Self {
        let base = VMRegister::from(instruction.memory_base());
        let index = VMRegister::from(instruction.memory_index());
        let scale = instruction.memory_index_scale() as u8;
        let displacement = (instruction.memory_displacement64() as i64)
            .try_into()
            .unwrap();
        let segment = VMSegment::from(instruction.segment_prefix());

        Self {
            base,
            index,
            scale,
            displacement,
            segment,
        }
    }
}

mapped! {
    VMAction {
        Jump,
        Call,
        Skip,
    }
}

mapped! {
    VMExpression {
        Flag,

        Register,
        Immediate,

        Inv,
        Not,

        And,
        Or,
        Xor,
        Add,
        Sub,
        Mul,
        Shl,
        Shr,
    }
}

#[derive(Debug, Clone)]
pub enum Expression {
    Flag(Flag),
    Register(VMRegister),
    Immediate(u64),
    Inv(Box<Expression>),
    Not(Box<Expression>),
    And(Box<Expression>, Box<Expression>),
    Or(Box<Expression>, Box<Expression>),
    Xor(Box<Expression>, Box<Expression>),
    Add(Box<Expression>, Box<Expression>),
    Sub(Box<Expression>, Box<Expression>),
    Mul(Box<Expression>, Box<Expression>),
    Shl(Box<Expression>, Box<Expression>),
    Shr(Box<Expression>, Box<Expression>),
}

impl Expression {
    pub fn cmp(flag: Flag, value: u8) -> Expression {
        if value == 1 {
            Expression::Flag(flag)
        } else {
            Expression::Not(Box::new(Expression::Flag(flag)))
        }
    }

    pub(super) fn eq(first: Flag, second: Flag) -> Expression {
        Expression::Not(Box::new(Expression::Xor(
            Box::new(Expression::Flag(first)),
            Box::new(Expression::Flag(second)),
        )))
    }

    pub(super) fn neq(first: Flag, second: Flag) -> Expression {
        Expression::Xor(
            Box::new(Expression::Flag(first)),
            Box::new(Expression::Flag(second)),
        )
    }

    pub(super) fn all(conditions: Vec<Expression>) -> Expression {
        conditions
            .into_iter()
            .reduce(|accumulator, condition| {
                Expression::And(Box::new(accumulator), Box::new(condition))
            })
            .unwrap()
    }

    pub(super) fn any(conditions: Vec<Expression>) -> Expression {
        conditions
            .into_iter()
            .reduce(|accumulator, condition| {
                Expression::Or(Box::new(accumulator), Box::new(condition))
            })
            .unwrap()
    }

    pub(super) fn tautology() -> Expression {
        Expression::Not(Box::new(Expression::Xor(
            Box::new(Expression::Flag(Flag::Zero)),
            Box::new(Expression::Flag(Flag::Zero)),
        )))
    }

    pub(super) fn contradiction() -> Expression {
        Expression::Xor(
            Box::new(Expression::Flag(Flag::Zero)),
            Box::new(Expression::Flag(Flag::Zero)),
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Phase {
    Lift,
    Mutation,
    Permute,
    Scramble,
    Entangle,
    Immediate,
    Peephole,
    Fuse,
}

impl Phase {
    pub(super) fn identifier(&self) -> &'static str {
        match self {
            Self::Lift => "lift",
            Self::Mutation => "mutation",
            Self::Permute => "permute",
            Self::Scramble => "scramble",
            Self::Entangle => "entangle",
            Self::Immediate => "immediate",
            Self::Peephole => "peephole",
            Self::Fuse => "fuse",
        }
    }
}

pub fn lift(mapper: &mut Mapper, instructions: &[Instruction]) -> Option<Vec<Box<dyn Encode>>> {
    let mut output = Vec::<Box<dyn Encode>>::new();

    for instruction in instructions {
        let operations = match instruction.mnemonic() {
            Mnemonic::Ja
            | Mnemonic::Jae
            | Mnemonic::Jb
            | Mnemonic::Jbe
            | Mnemonic::Je
            | Mnemonic::Jg
            | Mnemonic::Jge
            | Mnemonic::Jl
            | Mnemonic::Jle
            | Mnemonic::Jne
            | Mnemonic::Jno
            | Mnemonic::Jnp
            | Mnemonic::Jns
            | Mnemonic::Jo
            | Mnemonic::Jp
            | Mnemonic::Js
            | Mnemonic::Jmp
            | Mnemonic::Call
            | Mnemonic::Ret => branch::encode(mapper, instruction)?,
            Mnemonic::Cmove
            | Mnemonic::Cmovne
            | Mnemonic::Cmova
            | Mnemonic::Cmovae
            | Mnemonic::Cmovb
            | Mnemonic::Cmovbe
            | Mnemonic::Cmovg
            | Mnemonic::Cmovge
            | Mnemonic::Cmovl
            | Mnemonic::Cmovle
            | Mnemonic::Cmovno
            | Mnemonic::Cmovnp
            | Mnemonic::Cmovns
            | Mnemonic::Cmovo
            | Mnemonic::Cmovp
            | Mnemonic::Cmovs => cmov::encode(mapper, instruction)?,
            Mnemonic::Add
            | Mnemonic::Sub
            | Mnemonic::Adc
            | Mnemonic::Sbb
            | Mnemonic::Shl
            | Mnemonic::Shr
            | Mnemonic::Sar
            | Mnemonic::Rol
            | Mnemonic::Ror
            | Mnemonic::Cmp
            | Mnemonic::Test
            | Mnemonic::And
            | Mnemonic::Or
            | Mnemonic::Xor
            | Mnemonic::Inc
            | Mnemonic::Dec
            | Mnemonic::Neg
            | Mnemonic::Not
            | Mnemonic::Pand
            | Mnemonic::Andps
            | Mnemonic::Andpd
            | Mnemonic::Vandps
            | Mnemonic::Por
            | Mnemonic::Orps
            | Mnemonic::Orpd
            | Mnemonic::Pxor
            | Mnemonic::Xorps
            | Mnemonic::Xorpd
            | Mnemonic::Vpxor
            | Mnemonic::Vxorps
            | Mnemonic::Pandn
            | Mnemonic::Andnps
            | Mnemonic::Andnpd
            | Mnemonic::Paddb
            | Mnemonic::Paddw
            | Mnemonic::Paddd
            | Mnemonic::Paddq
            | Mnemonic::Addps
            | Mnemonic::Addpd
            | Mnemonic::Vaddps
            | Mnemonic::Vaddpd
            | Mnemonic::Psubb
            | Mnemonic::Psubw
            | Mnemonic::Psubd
            | Mnemonic::Psubq
            | Mnemonic::Subps
            | Mnemonic::Subpd
            | Mnemonic::Vsubps
            | Mnemonic::Vsubpd
            | Mnemonic::Pmulld
            | Mnemonic::Vpmulld
            | Mnemonic::Pmullw
            | Mnemonic::Vpmullw
            | Mnemonic::Pmulhw
            | Mnemonic::Vpmulhw
            | Mnemonic::Mulps
            | Mnemonic::Vmulps
            | Mnemonic::Mulpd
            | Mnemonic::Vmulpd
            | Mnemonic::Divps
            | Mnemonic::Vdivps
            | Mnemonic::Divpd
            | Mnemonic::Vdivpd
            | Mnemonic::Pshufb
            | Mnemonic::Vpshufb
            | Mnemonic::Punpcklbw
            | Mnemonic::Vpunpcklbw
            | Mnemonic::Punpckhbw
            | Mnemonic::Vpunpckhbw
            | Mnemonic::Punpcklwd
            | Mnemonic::Vpunpcklwd
            | Mnemonic::Punpckhwd
            | Mnemonic::Vpunpckhwd
            | Mnemonic::Punpckldq
            | Mnemonic::Vpunpckldq
            | Mnemonic::Punpckhdq
            | Mnemonic::Vpunpckhdq
            | Mnemonic::Punpcklqdq
            | Mnemonic::Vpunpcklqdq
            | Mnemonic::Punpckhqdq
            | Mnemonic::Vpunpckhqdq
            | Mnemonic::Packsswb
            | Mnemonic::Vpacksswb
            | Mnemonic::Packuswb
            | Mnemonic::Vpackuswb
            | Mnemonic::Packssdw
            | Mnemonic::Vpackssdw
            | Mnemonic::Packusdw
            | Mnemonic::Vpackusdw => arithmetic::encode(instruction)?,
            Mnemonic::Mul | Mnemonic::Imul => multiply::encode(instruction)?,
            Mnemonic::Div | Mnemonic::Idiv => divide::encode(instruction)?,
            Mnemonic::Tzcnt => tzcnt::encode(instruction)?,
            Mnemonic::Bsr => bsr::encode(instruction)?,
            Mnemonic::Bswap => bswap::encode(instruction)?,
            Mnemonic::Cbw | Mnemonic::Cwde | Mnemonic::Cdqe => convert::encode(instruction)?,
            Mnemonic::Bt | Mnemonic::Bts | Mnemonic::Btr | Mnemonic::Btc => {
                bt::encode(instruction)?
            }
            Mnemonic::Xchg => xchg::encode(instruction)?,
            Mnemonic::Xadd => xadd::encode(instruction)?,
            Mnemonic::Cmpxchg => cmpxchg::encode(mapper, instruction)?,
            Mnemonic::Lea => lea::encode(instruction)?,
            Mnemonic::Mov
            | Mnemonic::Movaps
            | Mnemonic::Movups
            | Mnemonic::Movapd
            | Mnemonic::Movupd
            | Mnemonic::Movdqa
            | Mnemonic::Movdqu => transfer::encode(instruction)?,
            Mnemonic::Movd | Mnemonic::Movq => integer::encode(instruction)?,
            Mnemonic::Movss | Mnemonic::Movsd => scalar::encode(instruction)?,
            Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd => extend::encode(instruction)?,
            Mnemonic::Push | Mnemonic::Pop => stack::encode(instruction)?,
            Mnemonic::Pcmpeqb | Mnemonic::Vpcmpeqb => pcmpeqb::encode(instruction)?,
            Mnemonic::Pinsrw | Mnemonic::Vpinsrw => insert::encode(instruction)?,
            Mnemonic::Pshufd
            | Mnemonic::Vpshufd
            | Mnemonic::Pshuflw
            | Mnemonic::Vpshuflw
            | Mnemonic::Pshufhw
            | Mnemonic::Vpshufhw => shuffle::encode(instruction)?,
            Mnemonic::Pmovmskb => pmovskb::encode(instruction)?,
            Mnemonic::Seta
            | Mnemonic::Setae
            | Mnemonic::Setb
            | Mnemonic::Setbe
            | Mnemonic::Sete
            | Mnemonic::Setg
            | Mnemonic::Setge
            | Mnemonic::Setl
            | Mnemonic::Setle
            | Mnemonic::Setne
            | Mnemonic::Setno
            | Mnemonic::Setnp
            | Mnemonic::Setns
            | Mnemonic::Seto
            | Mnemonic::Setp
            | Mnemonic::Sets => set::encode(mapper, instruction)?,
            Mnemonic::Rdtsc => rdtsc::encode(instruction)?,
            Mnemonic::Rcpss => reciprocal::encode(instruction)?,
            Mnemonic::Cpuid => cpuid::encode(instruction)?,
            Mnemonic::Nop | Mnemonic::Int | Mnemonic::Int3 | Mnemonic::Ud2 | Mnemonic::Pause => {
                continue
            }
            _ => return None,
        };

        output.extend(operations);
    }

    Some(output)
}

pub fn assemble(rt: &mut Runtime, operations: &[Box<dyn Encode>]) -> Vec<u8> {
    let mut bytes = Vec::new();

    for operation in operations {
        if let Some(op) = operation.code() {
            rt.handle(op);

            bytes.push(rt.mapper.index(op));
        }

        bytes.extend(operation.encode(rt));
    }
    bytes
}

fn transforms(offset: u64, attestation: bool) -> Vec<Box<dyn Transform>> {
    let schedule = Rc::new(RefCell::new(Schedule::default()));

    vec![
        Box::new(Peephole),
        Box::new(Permute),
        Box::new(Scramble),
        Box::new(Entangle),
        Box::new(Fuse),
        Box::new(ImmediatePre {
            offset,
            attestation,
            schedule: schedule.clone(),
        }),
        Box::new(Mutation {
            schedule: schedule.clone(),
        }),
        Box::new(ImmediatePost {
            schedule: schedule.clone(),
        }),
        Box::new(Permute),
        Box::new(Peephole),
    ]
}

pub fn transform(
    rt: &mut Runtime,
    mut operations: Vec<Box<dyn Encode>>,
    offset: u64,
    attestation: bool,
    rng: Option<&mut dyn RngCore>,
) -> Vec<Box<dyn Encode>> {
    let rng: &mut dyn RngCore = match rng {
        Some(rng) => rng,
        None => &mut rand::thread_rng(),
    };

    for transform in &transforms(offset, attestation) {
        operations = transform.run(rt, operations, rng);
    }

    operations
}

pub fn transform_with_snapshots(
    rt: &mut Runtime,
    mut operations: Vec<Box<dyn Encode>>,
    offset: u64,
    attestation: bool,
    rng: Option<&mut dyn RngCore>,
) -> (Vec<Box<dyn Encode>>, Snapshots) {
    let rng: &mut dyn RngCore = match rng {
        Some(rng) => rng,
        None => &mut rand::thread_rng(),
    };

    let mut snapshots = Snapshots::new();
    snapshots.record(Phase::Lift, &operations);

    for transform in &transforms(offset, attestation) {
        operations = transform.run(rt, operations, rng);

        snapshots.record(transform.phase(), &operations);
    }

    (operations, snapshots)
}
