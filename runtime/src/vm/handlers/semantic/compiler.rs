use iced_x86::code_asm::{
    ah, ax, byte_ptr, cl, dl, dword_ptr, dx, get_gpr16, get_gpr32, get_gpr8, ptr, qword_ptr, r12,
    r13, r14, rax, rbp, rbx, rcx, rdx, rsp, word_ptr, xmm0, xmm1, ymm0, ymm1, AsmRegister32,
    AsmRegister64, CodeLabel,
};
use std::collections::{HashMap, HashSet};

use crate::{
    runtime::Runtime,
    utils::register_of_size,
    vm::{
        bytecode::{VMCode, VMInterleave, VMPrecision, VMRegister, VMWidth},
        handlers::{
            self,
            semantic::{
                allocator::{xmm, Allocator},
                obfuscation, Binary, Compare, Flags, Node, Operation, Program, Reference, Shift,
                Slot, Statement, Unary, Value,
            },
        },
        utils::{bytecode, register, scratch},
    },
};

macro_rules! sized {
    ($rt:expr, $width:expr, $src:expr, $unsigned:ident, $signed:ident) => {{
        let src = $src;
        match ($width.size(), $width == $width.signed()) {
            (1, false) => {
                let r = get_gpr8(register_of_size(src.into(), 1).unwrap()).unwrap();
                $rt.asm.$unsigned(r).unwrap();
            }
            (2, false) => {
                let r = get_gpr16(register_of_size(src.into(), 2).unwrap()).unwrap();
                $rt.asm.$unsigned(r).unwrap();
            }
            (4, false) => {
                let r = get_gpr32(register_of_size(src.into(), 4).unwrap()).unwrap();
                $rt.asm.$unsigned(r).unwrap();
            }
            (8, false) => $rt.asm.$unsigned(src).unwrap(),
            (1, true) => {
                let r = get_gpr8(register_of_size(src.into(), 1).unwrap()).unwrap();
                $rt.asm.$signed(r).unwrap();
            }
            (2, true) => {
                let r = get_gpr16(register_of_size(src.into(), 2).unwrap()).unwrap();
                $rt.asm.$signed(r).unwrap();
            }
            (4, true) => {
                let r = get_gpr32(register_of_size(src.into(), 4).unwrap()).unwrap();
                $rt.asm.$signed(r).unwrap();
            }
            (8, true) => $rt.asm.$signed(src).unwrap(),
            _ => unreachable!(),
        }
    }};
}

macro_rules! shift {
    ($rt:expr, $width:expr, $dst:expr, $op:ident) => {
        match $width.size() {
            1 => {
                let r = get_gpr8(register_of_size($dst.into(), 1).unwrap()).unwrap();
                $rt.asm.$op(r, cl).unwrap();
            }
            2 => {
                let r = get_gpr16(register_of_size($dst.into(), 2).unwrap()).unwrap();
                $rt.asm.$op(r, cl).unwrap();
            }
            4 => {
                let r = get_gpr32(register_of_size($dst.into(), 4).unwrap()).unwrap();
                $rt.asm.$op(r, cl).unwrap();
            }
            8 => $rt.asm.$op($dst, cl).unwrap(),
            _ => unreachable!(),
        }
    };
}

fn pinned(references: &[Reference]) -> Vec<Slot> {
    references
        .iter()
        .filter_map(|reference| match reference {
            Reference::Value(value) => Some(*value),
            Reference::Immediate(_) => None,
        })
        .collect()
}

fn gpr32(register: AsmRegister64) -> AsmRegister32 {
    get_gpr32(register_of_size(register.into(), 4).unwrap()).unwrap()
}

fn mask(rt: &mut Runtime, register: AsmRegister64, width: VMWidth) {
    match width.size() {
        1 => {
            let byte = get_gpr8(register_of_size(register.into(), 1).unwrap()).unwrap();
            rt.asm.movzx(register, byte).unwrap();
        }
        2 => {
            let word = get_gpr16(register_of_size(register.into(), 2).unwrap()).unwrap();
            rt.asm.movzx(register, word).unwrap();
        }
        4 => {
            let dword = get_gpr32(register_of_size(register.into(), 4).unwrap()).unwrap();
            rt.asm.mov(dword, dword).unwrap();
        }
        8 => {}
        _ => unreachable!(),
    }
}

fn slot(nodes: &[Node], value: Value) -> usize {
    let mut slot = 0;

    for node in &nodes[..value.node] {
        if node.results() > 1 {
            slot += node.results();
        }
    }

    slot + value.output
}

fn compile_precision(
    rt: &mut Runtime,
    allocator: &mut Allocator,
    integer_64: impl FnOnce(&mut Runtime) + 'static,
    float_64: impl FnOnce(&mut Runtime) + 'static,
    integer_32: impl FnOnce(&mut Runtime) + 'static,
    float_32: impl FnOnce(&mut Runtime) + 'static,
    integer_16: impl FnOnce(&mut Runtime) + 'static,
    float_16: impl FnOnce(&mut Runtime) + 'static,
    integer_8: impl FnOnce(&mut Runtime) + 'static,
    float_8: impl FnOnce(&mut Runtime) + 'static,
) {
    let precision = allocator.acquire(rt, &[], &[]);
    let selector = allocator.acquire(rt, &[], &[precision]);

    bytecode::read_byte_zx(rt, r13, gpr32(precision));
    bytecode::read_byte_zx(rt, r13, gpr32(selector));

    let mut epilogue = rt.asm.create_label();

    let lower64 = rt.mapper.index(VMWidth::Lower64) as u8;
    let lower32 = rt.mapper.index(VMWidth::Lower32) as u8;
    let lower16 = rt.mapper.index(VMWidth::Lower16) as u8;
    let lower8 = rt.mapper.index(VMWidth::Lower8) as u8;
    let integer = rt.mapper.index(VMPrecision::Integer) as u8;
    let float = rt.mapper.index(VMPrecision::Float) as u8;

    rt.switch(
        precision,
        epilogue,
        vec![
            (
                vec![lower64],
                Box::new(move |rt| {
                    let mut epilogue = rt.asm.create_label();
                    rt.switch(
                        selector,
                        epilogue,
                        vec![
                            (vec![integer], Box::new(integer_64)),
                            (vec![float], Box::new(float_64)),
                        ],
                    );
                    rt.asm.set_label(&mut epilogue).unwrap();
                }),
            ),
            (
                vec![lower32],
                Box::new(move |rt| {
                    let mut epilogue = rt.asm.create_label();
                    rt.switch(
                        selector,
                        epilogue,
                        vec![
                            (vec![integer], Box::new(integer_32)),
                            (vec![float], Box::new(float_32)),
                        ],
                    );
                    rt.asm.set_label(&mut epilogue).unwrap();
                }),
            ),
            (
                vec![lower16],
                Box::new(move |rt| {
                    let mut epilogue = rt.asm.create_label();
                    rt.switch(
                        selector,
                        epilogue,
                        vec![
                            (vec![integer], Box::new(integer_16)),
                            (vec![float], Box::new(float_16)),
                        ],
                    );
                    rt.asm.set_label(&mut epilogue).unwrap();
                }),
            ),
            (
                vec![lower8],
                Box::new(move |rt| {
                    let mut epilogue = rt.asm.create_label();
                    rt.switch(
                        selector,
                        epilogue,
                        vec![
                            (vec![integer], Box::new(integer_8)),
                            (vec![float], Box::new(float_8)),
                        ],
                    );
                    rt.asm.set_label(&mut epilogue).unwrap();
                }),
            ),
        ],
    );

    rt.asm.set_label(&mut epilogue).unwrap();
}

fn compile_extension(
    rt: &mut Runtime,
    allocator: &mut Allocator,
    float_64: impl FnOnce(&mut Runtime) + 'static,
    integer_32: impl FnOnce(&mut Runtime) + 'static,
    float_32: impl FnOnce(&mut Runtime) + 'static,
    integer_high_16: impl FnOnce(&mut Runtime) + 'static,
    integer_low_16: impl FnOnce(&mut Runtime) + 'static,
) {
    let precision = allocator.acquire(rt, &[], &[]);
    let selector = allocator.acquire(rt, &[], &[precision]);

    bytecode::read_byte_zx(rt, r13, gpr32(precision));
    bytecode::read_byte_zx(rt, r13, gpr32(selector));

    let mut epilogue = rt.asm.create_label();

    let lower64 = rt.mapper.index(VMWidth::Lower64) as u8;
    let lower32 = rt.mapper.index(VMWidth::Lower32) as u8;
    let higher16 = rt.mapper.index(VMWidth::Higher16) as u8;
    let lower16 = rt.mapper.index(VMWidth::Lower16) as u8;
    let integer = rt.mapper.index(VMPrecision::Integer) as u8;
    let float = rt.mapper.index(VMPrecision::Float) as u8;

    rt.switch(
        precision,
        epilogue,
        vec![
            (
                vec![lower64],
                Box::new(move |rt| {
                    let mut epilogue = rt.asm.create_label();
                    rt.switch(selector, epilogue, vec![(vec![float], Box::new(float_64))]);
                    rt.asm.set_label(&mut epilogue).unwrap();
                }),
            ),
            (
                vec![lower32],
                Box::new(move |rt| {
                    let mut epilogue = rt.asm.create_label();
                    rt.switch(
                        selector,
                        epilogue,
                        vec![
                            (vec![integer], Box::new(integer_32)),
                            (vec![float], Box::new(float_32)),
                        ],
                    );
                    rt.asm.set_label(&mut epilogue).unwrap();
                }),
            ),
            (
                vec![higher16],
                Box::new(move |rt| {
                    let mut epilogue = rt.asm.create_label();
                    rt.switch(
                        selector,
                        epilogue,
                        vec![(vec![integer], Box::new(integer_high_16))],
                    );
                    rt.asm.set_label(&mut epilogue).unwrap();
                }),
            ),
            (
                vec![lower16],
                Box::new(move |rt| {
                    let mut epilogue = rt.asm.create_label();
                    rt.switch(
                        selector,
                        epilogue,
                        vec![(vec![integer], Box::new(integer_low_16))],
                    );
                    rt.asm.set_label(&mut epilogue).unwrap();
                }),
            ),
        ],
    );

    rt.asm.set_label(&mut epilogue).unwrap();
}

fn compile_stride(
    rt: &mut Runtime,
    allocator: &mut Allocator,
    stride_64: impl FnOnce(&mut Runtime) + 'static,
    stride_32: impl FnOnce(&mut Runtime) + 'static,
) {
    let precision = allocator.acquire(rt, &[], &[]);

    bytecode::read_byte_zx(rt, r13, gpr32(precision));

    let mut epilogue = rt.asm.create_label();

    let lower64 = rt.mapper.index(VMWidth::Lower64) as u8;
    let lower32 = rt.mapper.index(VMWidth::Lower32) as u8;

    rt.switch(
        precision,
        epilogue,
        vec![
            (vec![lower64], Box::new(stride_64)),
            (vec![lower32], Box::new(stride_32)),
        ],
    );

    rt.asm.set_label(&mut epilogue).unwrap();
}

fn compile_interleave(
    rt: &mut Runtime,
    allocator: &mut Allocator,
    low_8: impl FnOnce(&mut Runtime) + 'static,
    low_16: impl FnOnce(&mut Runtime) + 'static,
    low_32: impl FnOnce(&mut Runtime) + 'static,
    low_64: impl FnOnce(&mut Runtime) + 'static,
    high_8: impl FnOnce(&mut Runtime) + 'static,
    high_16: impl FnOnce(&mut Runtime) + 'static,
    high_32: impl FnOnce(&mut Runtime) + 'static,
    high_64: impl FnOnce(&mut Runtime) + 'static,
) {
    let element = allocator.acquire(rt, &[], &[]);
    let side = allocator.acquire(rt, &[], &[element]);

    bytecode::read_byte_zx(rt, r13, gpr32(element));
    bytecode::read_byte_zx(rt, r13, gpr32(side));

    let mut epilogue = rt.asm.create_label();

    let lower8 = rt.mapper.index(VMWidth::Lower8) as u8;
    let lower16 = rt.mapper.index(VMWidth::Lower16) as u8;
    let lower32 = rt.mapper.index(VMWidth::Lower32) as u8;
    let lower64 = rt.mapper.index(VMWidth::Lower64) as u8;
    let low = rt.mapper.index(VMInterleave::Low) as u8;
    let high = rt.mapper.index(VMInterleave::High) as u8;

    rt.switch(
        element,
        epilogue,
        vec![
            (
                vec![lower8],
                Box::new(move |rt| {
                    let mut epilogue = rt.asm.create_label();
                    rt.switch(
                        side,
                        epilogue,
                        vec![(vec![low], Box::new(low_8)), (vec![high], Box::new(high_8))],
                    );
                    rt.asm.set_label(&mut epilogue).unwrap();
                }),
            ),
            (
                vec![lower16],
                Box::new(move |rt| {
                    let mut epilogue = rt.asm.create_label();
                    rt.switch(
                        side,
                        epilogue,
                        vec![
                            (vec![low], Box::new(low_16)),
                            (vec![high], Box::new(high_16)),
                        ],
                    );
                    rt.asm.set_label(&mut epilogue).unwrap();
                }),
            ),
            (
                vec![lower32],
                Box::new(move |rt| {
                    let mut epilogue = rt.asm.create_label();
                    rt.switch(
                        side,
                        epilogue,
                        vec![
                            (vec![low], Box::new(low_32)),
                            (vec![high], Box::new(high_32)),
                        ],
                    );
                    rt.asm.set_label(&mut epilogue).unwrap();
                }),
            ),
            (
                vec![lower64],
                Box::new(move |rt| {
                    let mut epilogue = rt.asm.create_label();
                    rt.switch(
                        side,
                        epilogue,
                        vec![
                            (vec![low], Box::new(low_64)),
                            (vec![high], Box::new(high_64)),
                        ],
                    );
                    rt.asm.set_label(&mut epilogue).unwrap();
                }),
            ),
        ],
    );

    rt.asm.set_label(&mut epilogue).unwrap();
}

fn compile_saturate(
    rt: &mut Runtime,
    allocator: &mut Allocator,
    signed_16: impl FnOnce(&mut Runtime) + 'static,
    unsigned_16: impl FnOnce(&mut Runtime) + 'static,
    signed_32: impl FnOnce(&mut Runtime) + 'static,
    unsigned_32: impl FnOnce(&mut Runtime) + 'static,
) {
    let element = allocator.acquire(rt, &[], &[]);

    bytecode::read_byte_zx(rt, r13, gpr32(element));

    let mut epilogue = rt.asm.create_label();

    let signed_word = rt.mapper.index(VMWidth::SLower16) as u8;
    let unsigned_word = rt.mapper.index(VMWidth::Lower16) as u8;
    let signed_dword = rt.mapper.index(VMWidth::SLower32) as u8;
    let unsigned_dword = rt.mapper.index(VMWidth::Lower32) as u8;

    rt.switch(
        element,
        epilogue,
        vec![
            (vec![signed_word], Box::new(signed_16)),
            (vec![unsigned_word], Box::new(unsigned_16)),
            (vec![signed_dword], Box::new(signed_32)),
            (vec![unsigned_dword], Box::new(unsigned_32)),
        ],
    );

    rt.asm.set_label(&mut epilogue).unwrap();
}

struct Lowering<'a> {
    nodes: &'a [Node],
    allocator: Allocator,
    compiled: HashSet<usize>,
}

impl Lowering<'_> {
    fn store_node(&self, rt: &mut Runtime, slot: usize, register: AsmRegister64) {
        rt.asm
            .mov(
                qword_ptr(rbp - self.allocator.offset(Slot::Node(slot))),
                register,
            )
            .unwrap();
    }

    fn store_local(&self, rt: &mut Runtime, local: usize, register: AsmRegister64) {
        rt.asm
            .mov(
                qword_ptr(rbp - self.allocator.offset(Slot::Local(local))),
                register,
            )
            .unwrap();
    }

    fn compile_node(&mut self, rt: &mut Runtime, value: Value) -> Reference {
        let nodes = self.nodes;

        match &nodes[value.node] {
            &Node::Input(index, _) => Reference::Value(Slot::Input(index)),
            &Node::Immediate(value) => Reference::Immediate(value as i64),
            &Node::Register(source, width) => {
                let source = self.compile_node(rt, source);
                let index = self.allocator.acquire(rt, &pinned(&[source]), &[]);
                self.allocator.copy_register(rt, source, index);
                self.allocator.consume(source);

                let dst = self.allocator.acquire(rt, &[], &[index]);

                rt.asm.mov(dst, ptr(r12 + index * 8)).unwrap();

                match width {
                    VMWidth::Lower64 | VMWidth::SLower64 => {}
                    VMWidth::Lower32 => {
                        let src = get_gpr32(register_of_size(dst.into(), 4).unwrap()).unwrap();
                        rt.asm.mov(src, src).unwrap();
                    }
                    VMWidth::Lower16 => {
                        let src = get_gpr16(register_of_size(dst.into(), 2).unwrap()).unwrap();
                        rt.asm.movzx(dst, src).unwrap();
                    }
                    VMWidth::Higher8 => {
                        rt.asm.shr(dst, 0x8).unwrap();
                        let src = get_gpr8(register_of_size(dst.into(), 1).unwrap()).unwrap();
                        rt.asm.movzx(dst, src).unwrap();
                    }
                    VMWidth::Lower8 => {
                        let src = get_gpr8(register_of_size(dst.into(), 1).unwrap()).unwrap();
                        rt.asm.movzx(dst, src).unwrap();
                    }
                    VMWidth::SLower32 => {
                        let src = get_gpr32(register_of_size(dst.into(), 4).unwrap()).unwrap();
                        rt.asm.movsxd(dst, src).unwrap();
                    }
                    VMWidth::SLower16 => {
                        let src = get_gpr16(register_of_size(dst.into(), 2).unwrap()).unwrap();
                        rt.asm.movsx(dst, src).unwrap();
                    }
                    VMWidth::SLower8 => {
                        let src = get_gpr8(register_of_size(dst.into(), 1).unwrap()).unwrap();
                        rt.asm.movsx(dst, src).unwrap();
                    }
                    _ => unreachable!(),
                }

                let tmp = self.allocator.temporary();
                self.allocator.replace_register(dst, tmp, true);

                Reference::Value(tmp)
            }
            &Node::Local(index) => {
                let slot = self.allocator.offset(Slot::Local(index));
                let dst = self.allocator.acquire(rt, &[], &[]);

                rt.asm.mov(dst, qword_ptr(rbp - slot)).unwrap();

                let tmp = self.allocator.temporary();
                self.allocator.replace_register(dst, tmp, true);

                Reference::Value(tmp)
            }
            &Node::Flag(flag) => {
                let dst = self.allocator.acquire(rt, &[], &[]);

                register::load(rt, r12, dst, VMRegister::Flags);

                let bit = rt.mapper.index(flag) as i32;

                if bit > 0 {
                    rt.asm.shr(dst, bit).unwrap();
                }

                rt.asm.and(dst, 0x1).unwrap();

                let tmp = self.allocator.temporary();
                self.allocator.replace_register(dst, tmp, true);

                Reference::Value(tmp)
            }
            &Node::Segment => {
                let dst = self.allocator.acquire(rt, &[], &[]);

                rt.asm.mov(dst, qword_ptr(0x30).gs()).unwrap();

                let tmp = self.allocator.temporary();
                self.allocator.replace_register(dst, tmp, true);

                Reference::Value(tmp)
            }
            &Node::SignBit(width) => Reference::Immediate(width.mask().ilog2() as i64),
            &Node::BitSize(width) => Reference::Immediate((width.size() * 8) as i64),
            &Node::ByteMask(n, width) => {
                Reference::Immediate(((0xFF as u64) << ((width.size() - 1 - n) * 8)) as i64)
            }
            &Node::Memory(address, width) => {
                let address = self.compile_node(rt, address);

                let pinned = pinned(&[address]);

                let base = self.allocator.acquire(rt, &pinned, &[]);
                self.allocator.copy_register(rt, address, base);
                self.allocator.consume(address);

                match width {
                    VMWidth::Lower256 => {
                        let dst = self.allocator.acquire_vector(rt, &[], &[]);
                        rt.asm.vmovups(dst, ptr(base)).unwrap();
                        let tmp = self.allocator.temporary();
                        self.allocator.replace_vector(dst, tmp, true);
                        return Reference::Value(tmp);
                    }
                    VMWidth::Lower128 => {
                        let dst = self.allocator.acquire_vector(rt, &[], &[]);
                        rt.asm.movups(xmm(dst), ptr(base)).unwrap();
                        let tmp = self.allocator.temporary();
                        self.allocator.replace_vector(dst, tmp, true);
                        return Reference::Value(tmp);
                    }
                    _ => {}
                }

                let dst = self.allocator.acquire(rt, &[], &[base]);

                match width {
                    VMWidth::Lower64 | VMWidth::SLower64 => rt.asm.mov(dst, ptr(base)).unwrap(),
                    VMWidth::Lower32 => {
                        let destination =
                            get_gpr32(register_of_size(dst.into(), 4).unwrap()).unwrap();
                        rt.asm.mov(destination, ptr(base)).unwrap();
                    }
                    VMWidth::Lower16 => rt.asm.movzx(dst, word_ptr(base)).unwrap(),
                    VMWidth::Higher8 | VMWidth::Lower8 => {
                        rt.asm.movzx(dst, byte_ptr(base)).unwrap()
                    }
                    VMWidth::SLower32 => rt.asm.movsxd(dst, dword_ptr(base)).unwrap(),
                    VMWidth::SLower16 => rt.asm.movsx(dst, word_ptr(base)).unwrap(),
                    VMWidth::SLower8 => rt.asm.movsx(dst, byte_ptr(base)).unwrap(),
                    _ => unreachable!(),
                }

                let tmp = self.allocator.temporary();
                self.allocator.replace_register(dst, tmp, true);
                Reference::Value(tmp)
            }
            &Node::Unary(operator, inner, width) => match operator {
                Unary::Not => {
                    let src = self.compile_node(rt, inner);
                    let dst = self.allocator.acquire(rt, &[], &[]);
                    self.allocator.copy_register(rt, src, dst);
                    mask(rt, dst, width);
                    rt.asm.not(dst).unwrap();
                    mask(rt, dst, width);
                    self.allocator.consume(src);

                    let tmp = self.allocator.temporary();
                    self.allocator.replace_register(dst, tmp, true);
                    Reference::Value(tmp)
                }
                Unary::Parity => {
                    let src = self.compile_node(rt, inner);
                    let dst = self.allocator.acquire(rt, &[], &[]);
                    self.allocator.copy_register(rt, src, dst);

                    let byte = get_gpr8(register_of_size(dst.into(), 1).unwrap()).unwrap();
                    rt.asm.movzx(dst, byte).unwrap();
                    rt.asm.popcnt(dst, dst).unwrap();
                    rt.asm.not(dst).unwrap();
                    rt.asm.and(dst, 0x1).unwrap();
                    self.allocator.consume(src);

                    let tmp = self.allocator.temporary();
                    self.allocator.replace_register(dst, tmp, true);
                    Reference::Value(tmp)
                }
                Unary::Tzcnt => {
                    let value = self.compile_node(rt, inner);
                    let src = self.allocator.acquire(rt, &[], &[]);
                    self.allocator.copy_register(rt, value, src);
                    self.allocator.consume(value);

                    let mask = self.allocator.acquire(rt, &[], &[src]);
                    rt.asm.mov(mask, width.mask() as i64).unwrap();
                    rt.asm.and(src, mask).unwrap();
                    self.allocator.spill(rt, mask);

                    let dst = self.allocator.acquire(rt, &[], &[src]);

                    match width.size() {
                        2 => {
                            let d = get_gpr16(register_of_size(dst.into(), 2).unwrap()).unwrap();
                            let s = get_gpr16(register_of_size(src.into(), 2).unwrap()).unwrap();
                            rt.asm.tzcnt(d, s).unwrap();
                        }
                        4 => {
                            let d = get_gpr32(register_of_size(dst.into(), 4).unwrap()).unwrap();
                            let s = get_gpr32(register_of_size(src.into(), 4).unwrap()).unwrap();
                            rt.asm.tzcnt(d, s).unwrap();
                        }
                        8 => rt.asm.tzcnt(dst, src).unwrap(),
                        _ => unreachable!(),
                    }

                    let tmp = self.allocator.temporary();
                    self.allocator.replace_register(dst, tmp, true);
                    Reference::Value(tmp)
                }
            },
            &Node::Binary(operator, first, second, width) => {
                if matches!(width, VMWidth::Lower128 | VMWidth::Lower256) {
                    return self.compile_vector(rt, operator, first, second, width);
                }

                let first = self.compile_node(rt, first);
                let second = self.compile_node(rt, second);

                let pinned = pinned(&[first, second]);

                let dst = self.allocator.acquire(rt, &pinned, &[]);
                self.allocator.copy_register(rt, first, dst);
                mask(rt, dst, width);

                let src = self.allocator.acquire(rt, &pinned, &[dst]);
                self.allocator.copy_register(rt, second, src);
                mask(rt, src, width);

                match operator {
                    Binary::Add => rt.asm.add(dst, src).unwrap(),
                    Binary::Sub => rt.asm.sub(dst, src).unwrap(),
                    Binary::Mul => rt.asm.imul_2(dst, src).unwrap(),
                    Binary::And => rt.asm.and(dst, src).unwrap(),
                    Binary::Or => rt.asm.or(dst, src).unwrap(),
                    Binary::Xor => rt.asm.xor(dst, src).unwrap(),
                    Binary::Div | Binary::AndNot => unreachable!(),
                }

                mask(rt, dst, width);

                self.allocator.consume(first);
                self.allocator.consume(second);

                if src != dst {
                    self.allocator.spill(rt, src);
                }

                let tmp = self.allocator.temporary();
                self.allocator.replace_register(dst, tmp, true);

                Reference::Value(tmp)
            }
            &Node::Shift(operator, first, second, width) => {
                let first = self.compile_node(rt, first);
                let second = self.compile_node(rt, second);

                let pinned = pinned(&[first, second]);

                self.allocator.copy_register(rt, second, rcx);

                let dst = self.allocator.acquire(rt, &pinned, &[rcx]);
                self.allocator.copy_register(rt, first, dst);
                mask(rt, dst, width);

                match operator {
                    Shift::Shl => shift!(rt, width, dst, shl),
                    Shift::Shr => shift!(rt, width, dst, shr),
                    Shift::Sar => shift!(rt, width, dst, sar),
                    Shift::Rol => shift!(rt, width, dst, rol),
                    Shift::Ror => shift!(rt, width, dst, ror),
                }

                mask(rt, dst, width);

                self.allocator.consume(first);
                self.allocator.consume(second);

                let tmp = self.allocator.temporary();
                self.allocator.replace_register(dst, tmp, true);

                Reference::Value(tmp)
            }
            &Node::Compare(operator, first, second, width) => {
                if let Compare::PackedByteEqual = operator {
                    return self.compile_packed_byte_equal(rt, first, second, width);
                }

                let first = self.compile_node(rt, first);
                let second = self.compile_node(rt, second);

                let pinned = pinned(&[first, second]);

                let dst = self.allocator.acquire(rt, &pinned, &[]);
                self.allocator.copy_register(rt, first, dst);
                mask(rt, dst, width);

                let src = self.allocator.acquire(rt, &pinned, &[dst]);
                self.allocator.copy_register(rt, second, src);
                mask(rt, src, width);

                let tmp = self.allocator.acquire(rt, &pinned, &[dst, src]);

                let byte = get_gpr8(register_of_size(tmp.into(), 1).unwrap()).unwrap();

                match operator {
                    Compare::Equal => {
                        rt.asm.cmp(dst, src).unwrap();
                        rt.asm.sete(byte).unwrap();
                    }
                    Compare::LessThan => {
                        rt.asm.cmp(dst, src).unwrap();
                        rt.asm.setb(byte).unwrap();
                    }
                    Compare::GreaterThan => {
                        rt.asm.cmp(dst, src).unwrap();
                        rt.asm.seta(byte).unwrap();
                    }
                    Compare::BitSet => {
                        rt.asm.bt(dst, src).unwrap();
                        rt.asm.setc(byte).unwrap();
                    }
                    Compare::PackedByteEqual => unreachable!(),
                }

                rt.asm.movzx(tmp, byte).unwrap();

                self.allocator.consume(first);
                self.allocator.consume(second);
                self.allocator.spill(rt, dst);

                if src != dst {
                    self.allocator.spill(rt, src);
                }

                let value = self.allocator.temporary();
                self.allocator.replace_register(tmp, value, true);

                Reference::Value(value)
            }
            &Node::Bsr(destination, source, width) => {
                let destination = self.compile_node(rt, destination);
                let source = self.compile_node(rt, source);

                let pinned = pinned(&[destination, source]);

                let dst = self.allocator.acquire(rt, &pinned, &[]);
                self.allocator.copy_register(rt, destination, dst);

                let src = self.allocator.acquire(rt, &pinned, &[dst]);
                self.allocator.copy_register(rt, source, src);

                let mask = self.allocator.acquire(rt, &pinned, &[dst, src]);
                rt.asm.mov(mask, width.mask() as i64).unwrap();
                rt.asm.and(src, mask).unwrap();
                self.allocator.spill(rt, mask);

                match width.size() {
                    2 => {
                        let d = get_gpr16(register_of_size(dst.into(), 2).unwrap()).unwrap();
                        let s = get_gpr16(register_of_size(src.into(), 2).unwrap()).unwrap();
                        rt.asm.bsr(d, s).unwrap();
                    }
                    4 => {
                        let d = get_gpr32(register_of_size(dst.into(), 4).unwrap()).unwrap();
                        let s = get_gpr32(register_of_size(src.into(), 4).unwrap()).unwrap();
                        rt.asm.bsr(d, s).unwrap();
                    }
                    8 => rt.asm.bsr(dst, src).unwrap(),
                    _ => unreachable!(),
                }

                self.allocator.consume(destination);
                self.allocator.consume(source);

                let tmp = self.allocator.temporary();
                self.allocator.replace_register(dst, tmp, true);

                Reference::Value(tmp)
            }
            &Node::Extend(inner, extend) => {
                let src = self.compile_node(rt, inner);
                let dst = self.allocator.acquire(rt, &[], &[]);
                self.allocator.copy_register(rt, src, dst);
                self.allocator.consume(src);

                let dword = get_gpr32(register_of_size(dst.into(), 4).unwrap()).unwrap();
                let word = get_gpr16(register_of_size(dst.into(), 2).unwrap()).unwrap();
                let byte = get_gpr8(register_of_size(dst.into(), 1).unwrap()).unwrap();

                match (extend.size(), extend == extend.signed()) {
                    (8, _) => {}
                    (4, false) => rt.asm.mov(dword, dword).unwrap(),
                    (4, true) => rt.asm.movsxd(dst, dword).unwrap(),
                    (2, false) => rt.asm.movzx(dst, word).unwrap(),
                    (2, true) => rt.asm.movsx(dst, word).unwrap(),
                    (1, false) => rt.asm.movzx(dst, byte).unwrap(),
                    (1, true) => rt.asm.movsx(dst, byte).unwrap(),
                    _ => unreachable!(),
                }

                let tmp = self.allocator.temporary();
                self.allocator.replace_register(dst, tmp, true);

                Reference::Value(tmp)
            }
            &Node::Exchange(first, second, width) => {
                let first = self.compile_node(rt, first);
                let second = self.compile_node(rt, second);

                let pinned = pinned(&[first, second]);

                let dst = self.allocator.acquire(rt, &pinned, &[]);
                self.allocator.copy_register(rt, first, dst);

                let src = self.allocator.acquire(rt, &pinned, &[dst]);
                self.allocator.copy_register(rt, second, src);

                match width.size() {
                    1 => {
                        let byte = get_gpr8(register_of_size(dst.into(), 1).unwrap()).unwrap();
                        rt.asm.xchg(ptr(src), byte).unwrap();
                    }
                    2 => {
                        let word = get_gpr16(register_of_size(dst.into(), 2).unwrap()).unwrap();
                        rt.asm.xchg(ptr(src), word).unwrap();
                    }
                    4 => {
                        let dword = get_gpr32(register_of_size(dst.into(), 4).unwrap()).unwrap();
                        rt.asm.xchg(ptr(src), dword).unwrap();
                    }
                    8 => {
                        rt.asm.xchg(ptr(src), dst).unwrap();
                    }
                    _ => unreachable!(),
                }

                self.allocator.consume(first);
                self.allocator.consume(second);

                let tmp = self.allocator.temporary();
                self.allocator.replace_register(dst, tmp, true);

                Reference::Value(tmp)
            }
            &Node::CompareExchange(first, second, third, width) => {
                let first = self.compile_node(rt, first);
                let second = self.compile_node(rt, second);
                let third = self.compile_node(rt, third);

                let pinned = pinned(&[first, second, third]);

                let src = self.allocator.acquire(rt, &pinned, &[rax]);
                self.allocator.copy_register(rt, second, src);

                let dst = self.allocator.acquire(rt, &pinned, &[rax, src]);
                self.allocator.copy_register(rt, third, dst);

                self.allocator.copy_register(rt, first, rax);

                match width.size() {
                    1 => {
                        let byte = get_gpr8(register_of_size(src.into(), 1).unwrap()).unwrap();
                        rt.asm.lock().cmpxchg(ptr(dst), byte).unwrap();
                    }
                    2 => {
                        let word = get_gpr16(register_of_size(src.into(), 2).unwrap()).unwrap();
                        rt.asm.lock().cmpxchg(ptr(dst), word).unwrap();
                    }
                    4 => {
                        let dword = get_gpr32(register_of_size(src.into(), 4).unwrap()).unwrap();
                        rt.asm.lock().cmpxchg(ptr(dst), dword).unwrap();
                    }
                    8 => {
                        rt.asm.lock().cmpxchg(ptr(dst), src).unwrap();
                    }
                    _ => unreachable!(),
                }

                self.allocator.consume(first);
                self.allocator.consume(second);
                self.allocator.consume(third);

                let tmp = self.allocator.temporary();
                self.allocator.replace_register(rax, tmp, true);

                Reference::Value(tmp)
            }
            &Node::LoadVector(width) => self.compile_load_vector(rt, width),
            &Node::PackedByteMask(value, width) => self.compile_packed_byte_mask(rt, value, width),
            &Node::Shuffle(first, second, width) => self.compile_shuffle(rt, first, second, width),
            &Node::Unpack(first, second, width) => self.compile_unpack(rt, first, second, width),
            &Node::Pack(first, second, width) => self.compile_pack(rt, first, second, width),
            Node::Compose(values, width) => self.compile_compose(rt, values, *width),
            &Node::Insert(vector, scalar, width) => self.compile_insert(rt, vector, scalar, width),
            &Node::WideMul(first, second, width) => {
                if self.compiled.insert(value.node) {
                    let base = slot(
                        nodes,
                        Value {
                            node: value.node,
                            output: 0,
                        },
                    );

                    let first = self.compile_node(rt, first);
                    let second = self.compile_node(rt, second);

                    let pinned = pinned(&[first, second]);

                    let src = self.allocator.acquire(rt, &pinned, &[rax]);
                    self.allocator.copy_register(rt, second, src);
                    self.allocator.copy_register(rt, first, rax);

                    self.allocator.spill(rt, rdx);

                    sized!(rt, width, src, mul, imul);

                    if width.size() == 1 {
                        rt.asm.movzx(rdx, ax).unwrap();
                        rt.asm.shr(rdx, 0x8).unwrap();
                    }

                    self.allocator.consume(first);
                    self.allocator.consume(second);

                    self.store_node(rt, base, rax);
                    self.store_node(rt, base + 1, rdx);
                }

                Reference::Value(Slot::Node(slot(nodes, value)))
            }
            &Node::Div(first, second, third, width) => {
                if self.compiled.insert(value.node) {
                    let base = slot(
                        nodes,
                        Value {
                            node: value.node,
                            output: 0,
                        },
                    );

                    let first = self.compile_node(rt, first);
                    let second = self.compile_node(rt, second);
                    let third = self.compile_node(rt, third);

                    let pinned = pinned(&[first, second, third]);

                    let src = self.allocator.acquire(rt, &pinned, &[rax, rdx]);

                    self.allocator.copy_register(rt, first, src);
                    self.allocator.copy_register(rt, second, rax);
                    self.allocator.copy_register(rt, third, rdx);

                    if width.size() == 1 {
                        rt.asm.mov(ah, dl).unwrap();
                    }

                    sized!(rt, width, src, div, idiv);

                    if width.size() == 1 {
                        rt.asm.movzx(dx, ah).unwrap();
                    }

                    self.allocator.consume(first);
                    self.allocator.consume(second);
                    self.allocator.consume(third);

                    self.store_node(rt, base, rax);
                    self.store_node(rt, base + 1, rdx);
                }

                Reference::Value(Slot::Node(slot(nodes, value)))
            }
            &Node::Reciprocal(value, _width) => {
                let value = self.compile_node(rt, value);

                let pinned = pinned(&[value]);

                let dst = self.allocator.acquire(rt, &pinned, &[]);
                self.allocator.copy_register(rt, value, dst);
                self.allocator.consume(value);

                let dst32 = get_gpr32(register_of_size(dst.into(), 4).unwrap()).unwrap();

                rt.asm.movd(xmm0, dst32).unwrap();
                rt.asm.rcpss(xmm0, xmm0).unwrap();
                rt.asm.movd(dst32, xmm0).unwrap();

                let tmp = self.allocator.temporary();
                self.allocator.replace_register(dst, tmp, true);

                Reference::Value(tmp)
            }
            &Node::Cpuid(leaf, subleaf) => {
                if self.compiled.insert(value.node) {
                    let base = slot(
                        nodes,
                        Value {
                            node: value.node,
                            output: 0,
                        },
                    );

                    let leaf = self.compile_node(rt, leaf);
                    let subleaf = self.compile_node(rt, subleaf);

                    self.allocator.copy_register(rt, leaf, rax);
                    self.allocator.copy_register(rt, subleaf, rcx);
                    self.allocator.consume(leaf);
                    self.allocator.consume(subleaf);

                    self.allocator.spill(rt, rdx);

                    rt.asm.push(rbx).unwrap();
                    rt.asm.cpuid().unwrap();

                    self.store_node(rt, base + 1, rbx);

                    rt.asm.pop(rbx).unwrap();

                    self.store_node(rt, base, rax);
                    self.store_node(rt, base + 2, rcx);
                    self.store_node(rt, base + 3, rdx);
                }

                Reference::Value(Slot::Node(slot(nodes, value)))
            }
            &Node::Timestamp => {
                if self.compiled.insert(value.node) {
                    let base = slot(
                        nodes,
                        Value {
                            node: value.node,
                            output: 0,
                        },
                    );

                    self.allocator.spill(rt, rax);
                    self.allocator.spill(rt, rdx);

                    rt.asm.rdtsc().unwrap();

                    self.store_node(rt, base, rax);
                    self.store_node(rt, base + 1, rdx);
                }

                Reference::Value(Slot::Node(slot(nodes, value)))
            }
            &Node::ExchangeAdd(first, second, width) => {
                if self.compiled.insert(value.node) {
                    let base = slot(
                        nodes,
                        Value {
                            node: value.node,
                            output: 0,
                        },
                    );

                    let first = self.compile_node(rt, first);
                    let second = self.compile_node(rt, second);

                    let pinned = pinned(&[first, second]);

                    let dst = self.allocator.acquire(rt, &pinned, &[]);
                    self.allocator.copy_register(rt, first, dst);

                    let src = self.allocator.acquire(rt, &pinned, &[dst]);
                    self.allocator.copy_register(rt, second, src);

                    match width.size() {
                        1 => {
                            let byte = get_gpr8(register_of_size(dst.into(), 1).unwrap()).unwrap();
                            rt.asm.lock().xadd(ptr(src), byte).unwrap();
                        }
                        2 => {
                            let word = get_gpr16(register_of_size(dst.into(), 2).unwrap()).unwrap();
                            rt.asm.lock().xadd(ptr(src), word).unwrap();
                        }
                        4 => {
                            let dword =
                                get_gpr32(register_of_size(dst.into(), 4).unwrap()).unwrap();
                            rt.asm.lock().xadd(ptr(src), dword).unwrap();
                        }
                        8 => {
                            rt.asm.lock().xadd(ptr(src), dst).unwrap();
                        }
                        _ => unreachable!(),
                    }

                    self.allocator.copy_register(rt, first, src);

                    rt.asm.add(src, dst).unwrap();

                    self.store_node(rt, base, src);
                    self.store_node(rt, base + 1, dst);

                    self.allocator.consume(first);
                    self.allocator.consume(second);
                }

                Reference::Value(Slot::Node(slot(nodes, value)))
            }
        }
    }

    fn compile_vector(
        &mut self,
        rt: &mut Runtime,
        operator: Binary,
        first: Value,
        second: Value,
        width: VMWidth,
    ) -> Reference {
        let first = self.compile_node(rt, first);
        let second = self.compile_node(rt, second);

        let pinned = pinned(&[first, second]);

        let dst = self.allocator.acquire_vector(rt, &pinned, &[]);
        self.allocator.copy_vector(rt, first, dst);

        let src = self.allocator.acquire_vector(rt, &pinned, &[dst]);
        self.allocator.copy_vector(rt, second, src);

        match operator {
            Binary::Add => match width {
                VMWidth::Lower256 => compile_precision(
                    rt,
                    &mut self.allocator,
                    move |rt| rt.asm.vpaddq(dst, dst, src).unwrap(),
                    move |rt| rt.asm.vaddpd(dst, dst, src).unwrap(),
                    move |rt| rt.asm.vpaddd(dst, dst, src).unwrap(),
                    move |rt| rt.asm.vaddps(dst, dst, src).unwrap(),
                    move |rt| rt.asm.vpaddw(dst, dst, src).unwrap(),
                    move |rt| rt.asm.vaddps(dst, dst, src).unwrap(),
                    move |rt| rt.asm.vpaddb(dst, dst, src).unwrap(),
                    move |rt| rt.asm.vaddps(dst, dst, src).unwrap(),
                ),
                VMWidth::Lower128 => compile_precision(
                    rt,
                    &mut self.allocator,
                    move |rt| rt.asm.paddq(xmm(dst), xmm(src)).unwrap(),
                    move |rt| rt.asm.addpd(xmm(dst), xmm(src)).unwrap(),
                    move |rt| rt.asm.paddd(xmm(dst), xmm(src)).unwrap(),
                    move |rt| rt.asm.addps(xmm(dst), xmm(src)).unwrap(),
                    move |rt| rt.asm.paddw(xmm(dst), xmm(src)).unwrap(),
                    move |rt| rt.asm.addps(xmm(dst), xmm(src)).unwrap(),
                    move |rt| rt.asm.paddb(xmm(dst), xmm(src)).unwrap(),
                    move |rt| rt.asm.addps(xmm(dst), xmm(src)).unwrap(),
                ),
                _ => unreachable!(),
            },
            Binary::Sub => match width {
                VMWidth::Lower256 => compile_precision(
                    rt,
                    &mut self.allocator,
                    move |rt| rt.asm.vpsubq(dst, dst, src).unwrap(),
                    move |rt| rt.asm.vsubpd(dst, dst, src).unwrap(),
                    move |rt| rt.asm.vpsubd(dst, dst, src).unwrap(),
                    move |rt| rt.asm.vsubps(dst, dst, src).unwrap(),
                    move |rt| rt.asm.vpsubw(dst, dst, src).unwrap(),
                    move |rt| rt.asm.vsubps(dst, dst, src).unwrap(),
                    move |rt| rt.asm.vpsubb(dst, dst, src).unwrap(),
                    move |rt| rt.asm.vsubps(dst, dst, src).unwrap(),
                ),
                VMWidth::Lower128 => compile_precision(
                    rt,
                    &mut self.allocator,
                    move |rt| rt.asm.psubq(xmm(dst), xmm(src)).unwrap(),
                    move |rt| rt.asm.subpd(xmm(dst), xmm(src)).unwrap(),
                    move |rt| rt.asm.psubd(xmm(dst), xmm(src)).unwrap(),
                    move |rt| rt.asm.subps(xmm(dst), xmm(src)).unwrap(),
                    move |rt| rt.asm.psubw(xmm(dst), xmm(src)).unwrap(),
                    move |rt| rt.asm.subps(xmm(dst), xmm(src)).unwrap(),
                    move |rt| rt.asm.psubb(xmm(dst), xmm(src)).unwrap(),
                    move |rt| rt.asm.subps(xmm(dst), xmm(src)).unwrap(),
                ),
                _ => unreachable!(),
            },
            Binary::Mul => match width {
                VMWidth::Lower256 => compile_extension(
                    rt,
                    &mut self.allocator,
                    move |rt| rt.asm.vmulpd(dst, dst, src).unwrap(),
                    move |rt| rt.asm.vpmulld(dst, dst, src).unwrap(),
                    move |rt| rt.asm.vmulps(dst, dst, src).unwrap(),
                    move |rt| rt.asm.vpmulhw(dst, dst, src).unwrap(),
                    move |rt| rt.asm.vpmullw(dst, dst, src).unwrap(),
                ),
                VMWidth::Lower128 => compile_extension(
                    rt,
                    &mut self.allocator,
                    move |rt| rt.asm.mulpd(xmm(dst), xmm(src)).unwrap(),
                    move |rt| rt.asm.pmulld(xmm(dst), xmm(src)).unwrap(),
                    move |rt| rt.asm.mulps(xmm(dst), xmm(src)).unwrap(),
                    move |rt| rt.asm.pmulhw(xmm(dst), xmm(src)).unwrap(),
                    move |rt| rt.asm.pmullw(xmm(dst), xmm(src)).unwrap(),
                ),
                _ => unreachable!(),
            },
            Binary::Div => match width {
                VMWidth::Lower256 => compile_stride(
                    rt,
                    &mut self.allocator,
                    move |rt| rt.asm.vdivpd(dst, dst, src).unwrap(),
                    move |rt| rt.asm.vdivps(dst, dst, src).unwrap(),
                ),
                VMWidth::Lower128 => compile_stride(
                    rt,
                    &mut self.allocator,
                    move |rt| rt.asm.divpd(xmm(dst), xmm(src)).unwrap(),
                    move |rt| rt.asm.divps(xmm(dst), xmm(src)).unwrap(),
                ),
                _ => unreachable!(),
            },
            Binary::And => match width {
                VMWidth::Lower256 => rt.asm.vpand(dst, dst, src).unwrap(),
                VMWidth::Lower128 => rt.asm.pand(xmm(dst), xmm(src)).unwrap(),
                _ => unreachable!(),
            },
            Binary::Or => match width {
                VMWidth::Lower256 => rt.asm.vpor(dst, dst, src).unwrap(),
                VMWidth::Lower128 => rt.asm.por(xmm(dst), xmm(src)).unwrap(),
                _ => unreachable!(),
            },
            Binary::Xor => match width {
                VMWidth::Lower256 => rt.asm.vpxor(dst, dst, src).unwrap(),
                VMWidth::Lower128 => rt.asm.pxor(xmm(dst), xmm(src)).unwrap(),
                _ => unreachable!(),
            },
            Binary::AndNot => match width {
                VMWidth::Lower256 => rt.asm.vpandn(dst, dst, src).unwrap(),
                VMWidth::Lower128 => rt.asm.pandn(xmm(dst), xmm(src)).unwrap(),
                _ => unreachable!(),
            },
        }

        self.allocator.consume(first);
        self.allocator.consume(second);

        if src != dst {
            self.allocator.spill_vector(rt, src);
        }

        let tmp = self.allocator.temporary();
        self.allocator.replace_vector(dst, tmp, true);
        Reference::Value(tmp)
    }

    fn compile_packed_byte_equal(
        &mut self,
        rt: &mut Runtime,
        first: Value,
        second: Value,
        width: VMWidth,
    ) -> Reference {
        let first = self.compile_node(rt, first);
        let second = self.compile_node(rt, second);

        let pinned = pinned(&[first, second]);

        let dst = self.allocator.acquire_vector(rt, &pinned, &[]);
        self.allocator.copy_vector(rt, first, dst);

        let src = self.allocator.acquire_vector(rt, &pinned, &[dst]);
        self.allocator.copy_vector(rt, second, src);

        match width {
            VMWidth::Lower256 => rt.asm.vpcmpeqb(dst, dst, src).unwrap(),
            VMWidth::Lower128 => rt.asm.pcmpeqb(xmm(dst), xmm(src)).unwrap(),
            _ => unreachable!(),
        }

        self.allocator.consume(first);
        self.allocator.consume(second);

        if src != dst {
            self.allocator.spill_vector(rt, src);
        }

        let tmp = self.allocator.temporary();
        self.allocator.replace_vector(dst, tmp, true);
        Reference::Value(tmp)
    }

    fn compile_shuffle(
        &mut self,
        rt: &mut Runtime,
        first: Value,
        second: Value,
        width: VMWidth,
    ) -> Reference {
        let first = self.compile_node(rt, first);
        let second = self.compile_node(rt, second);

        let pinned = pinned(&[first, second]);

        let dst = self.allocator.acquire_vector(rt, &pinned, &[]);
        self.allocator.copy_vector(rt, first, dst);

        let src = self.allocator.acquire_vector(rt, &pinned, &[dst]);
        self.allocator.copy_vector(rt, second, src);

        match width {
            VMWidth::Lower256 => rt.asm.vpshufb(dst, dst, src).unwrap(),
            VMWidth::Lower128 => rt.asm.pshufb(xmm(dst), xmm(src)).unwrap(),
            _ => unreachable!(),
        }

        self.allocator.consume(first);
        self.allocator.consume(second);

        if src != dst {
            self.allocator.spill_vector(rt, src);
        }

        let tmp = self.allocator.temporary();
        self.allocator.replace_vector(dst, tmp, true);
        Reference::Value(tmp)
    }

    fn compile_unpack(
        &mut self,
        rt: &mut Runtime,
        first: Value,
        second: Value,
        width: VMWidth,
    ) -> Reference {
        let first = self.compile_node(rt, first);
        let second = self.compile_node(rt, second);

        let pinned = pinned(&[first, second]);

        let dst = self.allocator.acquire_vector(rt, &pinned, &[]);
        self.allocator.copy_vector(rt, first, dst);

        let src = self.allocator.acquire_vector(rt, &pinned, &[dst]);
        self.allocator.copy_vector(rt, second, src);

        match width {
            VMWidth::Lower256 => compile_interleave(
                rt,
                &mut self.allocator,
                move |rt| rt.asm.vpunpcklbw(dst, dst, src).unwrap(),
                move |rt| rt.asm.vpunpcklwd(dst, dst, src).unwrap(),
                move |rt| rt.asm.vpunpckldq(dst, dst, src).unwrap(),
                move |rt| rt.asm.vpunpcklqdq(dst, dst, src).unwrap(),
                move |rt| rt.asm.vpunpckhbw(dst, dst, src).unwrap(),
                move |rt| rt.asm.vpunpckhwd(dst, dst, src).unwrap(),
                move |rt| rt.asm.vpunpckhdq(dst, dst, src).unwrap(),
                move |rt| rt.asm.vpunpckhqdq(dst, dst, src).unwrap(),
            ),
            VMWidth::Lower128 => compile_interleave(
                rt,
                &mut self.allocator,
                move |rt| rt.asm.punpcklbw(xmm(dst), xmm(src)).unwrap(),
                move |rt| rt.asm.punpcklwd(xmm(dst), xmm(src)).unwrap(),
                move |rt| rt.asm.punpckldq(xmm(dst), xmm(src)).unwrap(),
                move |rt| rt.asm.punpcklqdq(xmm(dst), xmm(src)).unwrap(),
                move |rt| rt.asm.punpckhbw(xmm(dst), xmm(src)).unwrap(),
                move |rt| rt.asm.punpckhwd(xmm(dst), xmm(src)).unwrap(),
                move |rt| rt.asm.punpckhdq(xmm(dst), xmm(src)).unwrap(),
                move |rt| rt.asm.punpckhqdq(xmm(dst), xmm(src)).unwrap(),
            ),
            _ => unreachable!(),
        }

        self.allocator.consume(first);
        self.allocator.consume(second);

        if src != dst {
            self.allocator.spill_vector(rt, src);
        }

        let tmp = self.allocator.temporary();
        self.allocator.replace_vector(dst, tmp, true);
        Reference::Value(tmp)
    }

    fn compile_pack(
        &mut self,
        rt: &mut Runtime,
        first: Value,
        second: Value,
        width: VMWidth,
    ) -> Reference {
        let first = self.compile_node(rt, first);
        let second = self.compile_node(rt, second);

        let pinned = pinned(&[first, second]);

        let dst = self.allocator.acquire_vector(rt, &pinned, &[]);
        self.allocator.copy_vector(rt, first, dst);

        let src = self.allocator.acquire_vector(rt, &pinned, &[dst]);
        self.allocator.copy_vector(rt, second, src);

        match width {
            VMWidth::Lower256 => compile_saturate(
                rt,
                &mut self.allocator,
                move |rt| rt.asm.vpacksswb(dst, dst, src).unwrap(),
                move |rt| rt.asm.vpackuswb(dst, dst, src).unwrap(),
                move |rt| rt.asm.vpackssdw(dst, dst, src).unwrap(),
                move |rt| rt.asm.vpackusdw(dst, dst, src).unwrap(),
            ),
            VMWidth::Lower128 => compile_saturate(
                rt,
                &mut self.allocator,
                move |rt| rt.asm.packsswb(xmm(dst), xmm(src)).unwrap(),
                move |rt| rt.asm.packuswb(xmm(dst), xmm(src)).unwrap(),
                move |rt| rt.asm.packssdw(xmm(dst), xmm(src)).unwrap(),
                move |rt| rt.asm.packusdw(xmm(dst), xmm(src)).unwrap(),
            ),
            _ => unreachable!(),
        }

        self.allocator.consume(first);
        self.allocator.consume(second);

        if src != dst {
            self.allocator.spill_vector(rt, src);
        }

        let tmp = self.allocator.temporary();
        self.allocator.replace_vector(dst, tmp, true);
        Reference::Value(tmp)
    }

    fn compile_insert(
        &mut self,
        rt: &mut Runtime,
        vector: Value,
        scalar: Value,
        _width: VMWidth,
    ) -> Reference {
        let vector = self.compile_node(rt, vector);
        let scalar = self.compile_node(rt, scalar);

        let dst = self.allocator.acquire_vector(rt, &pinned(&[vector]), &[]);
        self.allocator.copy_vector(rt, vector, dst);
        self.allocator.consume(vector);

        let value = self.allocator.acquire(rt, &pinned(&[scalar]), &[]);
        self.allocator.copy_register(rt, scalar, value);
        self.allocator.consume(scalar);
        let source = gpr32(value);

        let position = self.allocator.acquire(rt, &[], &[value]);
        bytecode::read_byte_zx(rt, r13, gpr32(position));

        let mut epilogue = rt.asm.create_label();

        let cases = (0..8u8)
            .map(|slot| {
                (
                    vec![slot],
                    Box::new(move |rt: &mut Runtime| {
                        rt.asm.pinsrw(xmm(dst), source, slot as u32).unwrap();
                    }) as Box<dyn FnOnce(&mut Runtime)>,
                )
            })
            .collect::<Vec<(Vec<u8>, Box<dyn FnOnce(&mut Runtime)>)>>();

        rt.switch(position, epilogue, cases);

        rt.asm.set_label(&mut epilogue).unwrap();

        let tmp = self.allocator.temporary();
        self.allocator.replace_vector(dst, tmp, true);
        Reference::Value(tmp)
    }

    fn compile_compose(&mut self, rt: &mut Runtime, lanes: &[Value], width: VMWidth) -> Reference {
        let values = lanes
            .iter()
            .map(|&lane| self.compile_node(rt, lane))
            .collect::<Vec<Reference>>();

        let dst = self.allocator.acquire_vector(rt, &pinned(&values), &[]);

        let a = self.allocator.acquire(rt, &pinned(&values), &[]);
        self.allocator.copy_register(rt, values[0], a);
        rt.asm.movq(xmm(dst), a).unwrap();

        let b = self.allocator.acquire(rt, &pinned(&values), &[a]);
        self.allocator.copy_register(rt, values[1], b);
        rt.asm.pinsrq(xmm(dst), b, 1).unwrap();

        if width == VMWidth::Lower256 {
            let hi = self.allocator.acquire_vector(rt, &pinned(&values), &[dst]);

            let c = self.allocator.acquire(rt, &pinned(&values), &[]);
            self.allocator.copy_register(rt, values[2], c);
            rt.asm.movq(xmm(hi), c).unwrap();

            let d = self.allocator.acquire(rt, &pinned(&values), &[c]);
            self.allocator.copy_register(rt, values[3], d);
            rt.asm.pinsrq(xmm(hi), d, 1).unwrap();

            rt.asm.vinserti128(dst, dst, xmm(hi), 1).unwrap();

            self.allocator.spill_vector(rt, hi);
        }

        for &value in &values {
            self.allocator.consume(value);
        }

        let tmp = self.allocator.temporary();
        self.allocator.replace_vector(dst, tmp, true);
        Reference::Value(tmp)
    }

    fn compile_packed_byte_mask(
        &mut self,
        rt: &mut Runtime,
        value: Value,
        width: VMWidth,
    ) -> Reference {
        let value = self.compile_node(rt, value);

        let pinned = pinned(&[value]);
        let source = self.allocator.acquire_vector(rt, &pinned, &[]);
        self.allocator.copy_vector(rt, value, source);
        self.allocator.consume(value);

        let dst = self.allocator.acquire(rt, &[], &[]);
        let mask = get_gpr32(register_of_size(dst.into(), 4).unwrap()).unwrap();

        match width {
            VMWidth::Lower256 => rt.asm.vpmovmskb(mask, source).unwrap(),
            VMWidth::Lower128 => rt.asm.pmovmskb(mask, xmm(source)).unwrap(),
            _ => unreachable!(),
        }

        let tmp = self.allocator.temporary();
        self.allocator.replace_register(dst, tmp, true);
        Reference::Value(tmp)
    }

    fn compile_load_vector(&mut self, rt: &mut Runtime, width: VMWidth) -> Reference {
        let index = self.allocator.acquire(rt, &[], &[]);
        let selector = get_gpr32(register_of_size(index.into(), 4).unwrap()).unwrap();
        bytecode::read_byte_zx(rt, r13, selector);
        rt.asm.shl(index, 0x5).unwrap();

        let base = self.allocator.acquire(rt, &[], &[index]);
        register::load(rt, r12, base, VMRegister::VVector);

        match width {
            VMWidth::Lower64 => {
                rt.asm.mov(base, ptr(base + index)).unwrap();
                let tmp = self.allocator.temporary();
                self.allocator.replace_register(base, tmp, true);
                Reference::Value(tmp)
            }
            VMWidth::Lower32 => {
                let destination = get_gpr32(register_of_size(base.into(), 4).unwrap()).unwrap();
                rt.asm.mov(destination, ptr(base + index)).unwrap();
                let tmp = self.allocator.temporary();
                self.allocator.replace_register(base, tmp, true);
                Reference::Value(tmp)
            }
            VMWidth::Lower256 => {
                let dst = self.allocator.acquire_vector(rt, &[], &[]);
                rt.asm.vmovups(dst, ptr(base + index)).unwrap();
                let tmp = self.allocator.temporary();
                self.allocator.replace_vector(dst, tmp, true);
                Reference::Value(tmp)
            }
            VMWidth::Lower128 => {
                let dst = self.allocator.acquire_vector(rt, &[], &[]);
                rt.asm.movups(xmm(dst), ptr(base + index)).unwrap();
                let tmp = self.allocator.temporary();
                self.allocator.replace_vector(dst, tmp, true);
                Reference::Value(tmp)
            }
            _ => unreachable!(),
        }
    }

    fn compile_statements(&mut self, rt: &mut Runtime, statements: &[Statement]) {
        for statement in statements {
            self.compile_statement(rt, statement);
        }
    }

    fn compile_statement(&mut self, rt: &mut Runtime, statement: &Statement) {
        match statement {
            &Statement::WriteRegister(register, value, width) => {
                self.compile_write_register(rt, register, value, width)
            }
            &Statement::WriteMemory(address, value, width) => {
                self.compile_write_memory(rt, address, value, width)
            }
            &Statement::StoreMerge(value, width) => self.compile_store_merge(rt, value, width),
            &Statement::StoreExtend(value, width) => self.compile_store_extend(rt, value, width),
            &Statement::Assign(index, value) => self.compile_assign(rt, index, value),
            &Statement::Read(index, width) => self.compile_read(rt, index, width),
            &Statement::Advance(value) => self.compile_advance(rt, value),
            &Statement::Drop(value) => self.compile_drop(rt, value),
            Statement::Loop(counter, body) => self.compile_loop(rt, *counter, body),
            Statement::Select(selector, arms) => self.compile_select(rt, *selector, arms),
            Statement::When(condition, body) => self.compile_when(rt, *condition, body),
            Statement::Calls(selector, targets) => self.compile_calls(rt, *selector, targets),
        }
    }

    fn compile_calls(&mut self, rt: &mut Runtime, selector: Value, targets: &[CodeLabel]) {
        let value = self.compile_node(rt, selector);
        let register = self.allocator.acquire(rt, &[], &[rcx]);
        self.allocator.copy_register(rt, value, register);
        self.allocator.consume(value);

        self.allocator.dump(rt);

        rt.asm.mov(rcx, r13).unwrap();

        let cases = targets
            .iter()
            .enumerate()
            .map(|(index, &label)| (index, label))
            .collect::<Vec<(usize, CodeLabel)>>();

        rt.calls(register, cases);

        rt.asm.mov(r13, rax).unwrap();
    }

    fn compile_write_register(
        &mut self,
        rt: &mut Runtime,
        source: Value,
        value: Value,
        width: VMWidth,
    ) {
        let value = self.compile_node(rt, value);

        let source = self.compile_node(rt, source);
        let index = self.allocator.acquire(rt, &pinned(&[value, source]), &[]);
        self.allocator.copy_register(rt, source, index);
        self.allocator.consume(source);

        let src = self.allocator.acquire(rt, &pinned(&[value]), &[index]);
        self.allocator.copy_register(rt, value, src);

        match width {
            VMWidth::Lower64 | VMWidth::SLower64 => {
                rt.asm.mov(ptr(r12 + index * 8), src).unwrap();
            }
            VMWidth::Lower32 => {
                let source = get_gpr32(register_of_size(src.into(), 4).unwrap()).unwrap();
                rt.asm.mov(source, source).unwrap();
                rt.asm.mov(ptr(r12 + index * 8), src).unwrap();
            }
            VMWidth::Lower16 => {
                let source = get_gpr16(register_of_size(src.into(), 2).unwrap()).unwrap();
                rt.asm.mov(word_ptr(r12 + index * 8), source).unwrap();
            }
            VMWidth::Higher8 => {
                let source = get_gpr8(register_of_size(src.into(), 1).unwrap()).unwrap();
                rt.asm.mov(byte_ptr(r12 + index * 8 + 0x1), source).unwrap();
            }
            VMWidth::Lower8 => {
                let source = get_gpr8(register_of_size(src.into(), 1).unwrap()).unwrap();
                rt.asm.mov(byte_ptr(r12 + index * 8), source).unwrap();
            }
            _ => unreachable!(),
        }

        self.allocator.consume(value);
    }

    fn compile_write_memory(
        &mut self,
        rt: &mut Runtime,
        address: Value,
        value: Value,
        width: VMWidth,
    ) {
        let address = self.compile_node(rt, address);
        let value = self.compile_node(rt, value);

        let base = self.allocator.acquire(rt, &pinned(&[address, value]), &[]);
        self.allocator.copy_register(rt, address, base);
        self.allocator.consume(address);

        match width {
            VMWidth::Lower64 => {
                let src = self.allocator.acquire(rt, &pinned(&[value]), &[base]);
                self.allocator.copy_register(rt, value, src);
                rt.asm.mov(ptr(base), src).unwrap();
            }
            VMWidth::Lower32 => {
                let src = self.allocator.acquire(rt, &pinned(&[value]), &[base]);
                self.allocator.copy_register(rt, value, src);
                let source = get_gpr32(register_of_size(src.into(), 4).unwrap()).unwrap();
                rt.asm.mov(ptr(base), source).unwrap();
            }
            VMWidth::Lower16 => {
                let src = self.allocator.acquire(rt, &pinned(&[value]), &[base]);
                self.allocator.copy_register(rt, value, src);
                let source = get_gpr16(register_of_size(src.into(), 2).unwrap()).unwrap();
                rt.asm.mov(ptr(base), source).unwrap();
            }
            VMWidth::Lower8 | VMWidth::Higher8 => {
                let src = self.allocator.acquire(rt, &pinned(&[value]), &[base]);
                self.allocator.copy_register(rt, value, src);
                let source = get_gpr8(register_of_size(src.into(), 1).unwrap()).unwrap();
                rt.asm.mov(ptr(base), source).unwrap();
            }
            VMWidth::Lower256 => {
                self.allocator.copy_vector(rt, value, ymm0);
                rt.asm.vmovups(ptr(base), ymm0).unwrap();
            }
            VMWidth::Lower128 => {
                self.allocator.copy_vector(rt, value, ymm0);
                rt.asm.movups(ptr(base), xmm0).unwrap();
            }
            _ => unreachable!(),
        }

        self.allocator.consume(value);
    }

    fn compile_store_merge(&mut self, rt: &mut Runtime, value: Value, width: VMWidth) {
        let value = self.compile_node(rt, value);

        let index = self.allocator.acquire(rt, &pinned(&[value]), &[]);
        let selector = get_gpr32(register_of_size(index.into(), 4).unwrap()).unwrap();
        bytecode::read_byte_zx(rt, r13, selector);
        rt.asm.shl(index, 0x5).unwrap();

        let base = self.allocator.acquire(rt, &pinned(&[value]), &[index]);
        register::load(rt, r12, base, VMRegister::VVector);

        match width {
            VMWidth::Lower64 => {
                let src = self
                    .allocator
                    .acquire(rt, &pinned(&[value]), &[index, base]);
                self.allocator.copy_register(rt, value, src);
                rt.asm.mov(ptr(base + index), src).unwrap();
            }
            VMWidth::Lower32 => {
                let src = self
                    .allocator
                    .acquire(rt, &pinned(&[value]), &[index, base]);
                self.allocator.copy_register(rt, value, src);
                let source = get_gpr32(register_of_size(src.into(), 4).unwrap()).unwrap();
                rt.asm.mov(ptr(base + index), source).unwrap();
            }
            VMWidth::Lower256 => {
                self.allocator.copy_vector(rt, value, ymm0);
                rt.asm.vmovups(ptr(base + index), ymm0).unwrap();
            }
            VMWidth::Lower128 => {
                self.allocator.copy_vector(rt, value, ymm0);
                rt.asm.movups(ptr(base + index), xmm0).unwrap();
            }
            _ => unreachable!(),
        }

        self.allocator.consume(value);
    }

    fn compile_store_extend(&mut self, rt: &mut Runtime, value: Value, width: VMWidth) {
        let value = self.compile_node(rt, value);

        let index = self.allocator.acquire(rt, &pinned(&[value]), &[]);
        let selector = get_gpr32(register_of_size(index.into(), 4).unwrap()).unwrap();
        bytecode::read_byte_zx(rt, r13, selector);
        rt.asm.shl(index, 0x5).unwrap();

        let base = self.allocator.acquire(rt, &pinned(&[value]), &[index]);
        register::load(rt, r12, base, VMRegister::VVector);

        match width {
            VMWidth::Lower64 => {
                rt.asm.vmovups(ymm0, ptr(base + index)).unwrap();
                let src = self
                    .allocator
                    .acquire(rt, &pinned(&[value]), &[index, base]);
                self.allocator.copy_register(rt, value, src);
                rt.asm.movq(xmm0, src).unwrap();
                rt.asm.vmovups(ptr(base + index), ymm0).unwrap();
            }
            VMWidth::Lower32 => {
                rt.asm.vmovups(ymm0, ptr(base + index)).unwrap();
                let src = self
                    .allocator
                    .acquire(rt, &pinned(&[value]), &[index, base]);
                self.allocator.copy_register(rt, value, src);
                let source = get_gpr32(register_of_size(src.into(), 4).unwrap()).unwrap();
                rt.asm.movd(xmm0, source).unwrap();
                rt.asm.vmovups(ptr(base + index), ymm0).unwrap();
            }
            VMWidth::Lower256 => {
                self.allocator.copy_vector(rt, value, ymm0);
                rt.asm.vmovups(ptr(base + index), ymm0).unwrap();
            }
            VMWidth::Lower128 => {
                self.allocator.copy_vector(rt, value, ymm0);
                rt.asm.vmovaps(xmm0, xmm0).unwrap();
                rt.asm.vmovups(ptr(base + index), ymm0).unwrap();
            }
            _ => unreachable!(),
        }

        self.allocator.consume(value);
    }

    fn compile_assign(&mut self, rt: &mut Runtime, index: usize, value: Value) {
        let value = self.compile_node(rt, value);

        let pinned = pinned(&[value]);

        let dst = self.allocator.acquire(rt, &pinned, &[]);
        self.allocator.copy_register(rt, value, dst);
        self.allocator.consume(value);

        self.store_local(rt, index, dst);
    }

    fn compile_read(&mut self, rt: &mut Runtime, index: usize, width: VMWidth) {
        let dst = self.allocator.acquire(rt, &[], &[]);
        let register = get_gpr32(register_of_size(dst.into(), 4).unwrap()).unwrap();

        match width.size() {
            1 => bytecode::read_byte_zx(rt, r13, register),
            2 => bytecode::read_word_zx(rt, r13, register),
            4 => bytecode::read_dword(rt, r13, register),
            8 => bytecode::read_qword(rt, r13, dst),
            _ => unreachable!(),
        }

        self.store_local(rt, index, dst);
    }

    fn compile_advance(&mut self, rt: &mut Runtime, value: Value) {
        let value = self.compile_node(rt, value);

        let pinned = pinned(&[value]);

        let register = self.allocator.acquire(rt, &pinned, &[]);
        self.allocator.copy_register(rt, value, register);
        self.allocator.consume(value);

        rt.asm.add(r13, register).unwrap();
    }

    fn compile_drop(&mut self, rt: &mut Runtime, value: Value) {
        let value = self.compile_node(rt, value);
        self.allocator.consume(value);
    }

    fn compile_loop(&mut self, rt: &mut Runtime, counter: usize, body: &[Statement]) {
        let counter = Slot::Local(counter);

        let mut repeat = rt.asm.create_label();
        let mut done = rt.asm.create_label();

        rt.asm.set_label(&mut repeat).unwrap();
        rt.asm.zero_bytes().unwrap();

        let register = self.allocator.acquire(rt, &[], &[]);
        rt.asm
            .mov(register, qword_ptr(rbp - self.allocator.offset(counter)))
            .unwrap();
        rt.asm.test(register, register).unwrap();
        rt.asm.jz(done).unwrap();

        self.compile_statements(rt, body);

        let register = self.allocator.acquire(rt, &[], &[]);
        rt.asm
            .mov(register, qword_ptr(rbp - self.allocator.offset(counter)))
            .unwrap();
        rt.asm.sub(register, 1).unwrap();
        rt.asm
            .mov(qword_ptr(rbp - self.allocator.offset(counter)), register)
            .unwrap();
        rt.asm.jmp(repeat).unwrap();

        rt.asm.set_label(&mut done).unwrap();
        rt.asm.zero_bytes().unwrap();
    }

    fn compile_select(
        &mut self,
        rt: &mut Runtime,
        selector: Value,
        arms: &[(Vec<u64>, Vec<Statement>)],
    ) {
        let value = self.compile_node(rt, selector);
        let register = self.allocator.acquire(rt, &[], &[]);
        self.allocator.copy_register(rt, value, register);
        self.allocator.consume(value);

        let mut merge = rt.asm.create_label();

        let labels = arms
            .iter()
            .map(|_| rt.asm.create_label())
            .collect::<Vec<CodeLabel>>();

        let cases = arms
            .iter()
            .zip(&labels)
            .flat_map(|((keys, _), label)| keys.iter().map(move |key| (*key as u8, *label)))
            .collect::<Vec<(u8, CodeLabel)>>();

        rt.jumps(register, cases);

        for ((_, body), mut label) in arms.iter().zip(labels) {
            rt.asm.set_label(&mut label).unwrap();
            rt.asm.zero_bytes().unwrap();
            self.compile_statements(rt, body);
            rt.asm.jmp(merge).unwrap();
        }

        rt.asm.set_label(&mut merge).unwrap();
        rt.asm.zero_bytes().unwrap();
    }

    fn compile_when(&mut self, rt: &mut Runtime, condition: Value, body: &[Statement]) {
        let value = self.compile_node(rt, condition);
        let register = self.allocator.acquire(rt, &[], &[]);
        self.allocator.copy_register(rt, value, register);
        self.allocator.consume(value);
        rt.asm.test(register, register).unwrap();

        let mut skip = rt.asm.create_label();
        rt.asm.jz(skip).unwrap();

        self.compile_statements(rt, body);

        rt.asm.set_label(&mut skip).unwrap();
        rt.asm.zero_bytes().unwrap();
    }

    fn compile_flags(&mut self, rt: &mut Runtime, flags: &Flags) {
        let register = self.allocator.acquire(rt, &[], &[]);

        register::load(rt, r12, register, VMRegister::Flags);

        rt.asm
            .mov(
                qword_ptr(rbp - self.allocator.offset(Slot::Flags)),
                register,
            )
            .unwrap();

        self.allocator.untrack_register(register);

        for &(flag, value) in flags.values() {
            let value = self.compile_node(rt, value);

            let pinned = pinned(&[value]);

            let dst = self.allocator.acquire(rt, &pinned, &[]);
            self.allocator.copy_register(rt, value, dst);
            self.allocator.consume(value);

            let bit = rt.mapper.index(flag) as i32;
            let mask = 1u32 << bit;

            rt.asm
                .and(dword_ptr(rbp - self.allocator.offset(Slot::Flags)), !mask)
                .unwrap();
            rt.asm.shl(dst, bit).unwrap();
            rt.asm
                .or(dword_ptr(rbp - self.allocator.offset(Slot::Flags)), dst)
                .unwrap();

            self.allocator.spill(rt, dst);
        }

        match flags.condition() {
            None => {
                let register = self.allocator.acquire(rt, &[], &[]);

                rt.asm
                    .mov(
                        register,
                        qword_ptr(rbp - self.allocator.offset(Slot::Flags)),
                    )
                    .unwrap();

                register::store(rt, r12, VMRegister::Flags, register);

                self.allocator.untrack_register(register);
            }
            Some(&condition) => {
                let condition = self.compile_node(rt, condition);

                let pinned = pinned(&[condition]);

                let selector = self.allocator.acquire(rt, &pinned, &[]);
                self.allocator.copy_register(rt, condition, selector);
                self.allocator.consume(condition);

                let register = self.allocator.acquire(rt, &[], &[selector]);

                rt.asm
                    .mov(
                        register,
                        qword_ptr(rbp - self.allocator.offset(Slot::Flags)),
                    )
                    .unwrap();

                let current = self.allocator.acquire(rt, &[], &[selector, register]);
                register::load(rt, r12, current, VMRegister::Flags);

                rt.asm.test(selector, selector).unwrap();
                rt.asm.cmovz(register, current).unwrap();

                register::store(rt, r12, VMRegister::Flags, register);
            }
        }
    }
}

fn variants(program: &Program) -> Vec<Operation> {
    program
        .variants
        .iter()
        .map(obfuscation::operation)
        .collect()
}

pub(crate) fn compile(rt: &mut Runtime, program: &Program) {
    let variants = variants(program);
    let size = variants
        .iter()
        .map(|operation| frame(operation, program.widths))
        .max()
        .unwrap();

    let representative = &variants[0];
    let inputs = vec![None; representative.operands()];
    let outputs = vec![
        None;
        representative
            .outputs
            .as_ref()
            .map_or(0, |values| values.len())
    ];

    prologue(rt, size);
    rt.asm.mov(r13, rcx).unwrap();

    compile_member(rt, program.widths, &variants, &inputs, &outputs);

    rt.asm.mov(rax, r13).unwrap();
    epilogue(rt, size);

    rt.asm.ret().unwrap();
}

pub(crate) fn compile_compound(rt: &mut Runtime, members: &[VMCode]) {
    let programs = members
        .iter()
        .map(|&member| handlers::operation(rt, member).unwrap())
        .collect::<Vec<Program>>();

    let mut stack = Vec::<usize>::new();
    let mut consumed = HashSet::<usize>::new();
    let mut sources = Vec::<Vec<Option<usize>>>::new();
    let mut products = Vec::<Vec<usize>>::new();

    let mut counter = 0;

    for program in &programs {
        let representative = &program.variants[0];
        let consumes = representative.operands();
        let produces = representative
            .outputs
            .as_ref()
            .map_or(0, |values| values.len());

        let mut inputs = vec![None; consumes];

        for index in (0..consumes).rev() {
            if let Some(value) = stack.pop() {
                inputs[index] = Some(value);
                consumed.insert(value);
            }
        }

        sources.push(inputs);

        let mut outputs = Vec::with_capacity(produces);

        for _ in 0..produces {
            let value = counter;
            counter += 1;
            stack.push(value);
            outputs.push(value);
        }

        products.push(outputs);
    }

    let mut offsets = HashMap::<usize, i32>::new();

    let mut pool = Vec::<i32>::new();

    let mut peak = 0;

    let members = programs
        .iter()
        .map(variants)
        .collect::<Vec<Vec<Operation>>>();

    let base = members
        .iter()
        .zip(&programs)
        .flat_map(|(operations, program)| {
            operations
                .iter()
                .map(move |operation| frame(operation, program.widths))
        })
        .max()
        .unwrap_or(0);

    let region = programs
        .iter()
        .map(|program| cell(program.widths))
        .max()
        .unwrap_or(8);

    for index in 0..programs.len() {
        for value in sources[index].iter().flatten() {
            if let Some(offset) = offsets.get(value).copied() {
                pool.push(offset);
            }
        }

        for &value in &products[index] {
            if consumed.contains(&value) {
                let offset = pool.pop().unwrap_or_else(|| {
                    peak += 1;
                    base + peak * region
                });
                offsets.insert(value, offset);
            }
        }
    }

    let size = base + peak * region;

    prologue(rt, size);
    rt.asm.mov(r13, rcx).unwrap();

    for (index, program) in programs.iter().enumerate() {
        let inputs = sources[index]
            .iter()
            .map(|value| value.map(|value| offsets[&value]))
            .collect::<Vec<Option<i32>>>();

        let outputs = products[index]
            .iter()
            .map(|value| consumed.contains(value).then(|| offsets[value]))
            .collect::<Vec<Option<i32>>>();

        compile_member(rt, program.widths, &members[index], &inputs, &outputs);
    }

    rt.asm.mov(rax, r13).unwrap();
    epilogue(rt, size);

    rt.asm.ret().unwrap();
}

fn frame(operation: &Operation, widths: &[VMWidth]) -> i32 {
    let operands = operation.operands();
    let flags = !operation.flags.is_empty();
    let locals = operation.locals();
    let nodes = operation.nodes();
    let temporaries = operation.temporaries();
    let keys = operands + operation.outputs.as_ref().map_or(0, |values| values.len());

    let slots = operands + flags as usize + locals + nodes + keys + temporaries;

    ((slots as i32 * cell(widths)) + 15) & !15
}

fn cell(widths: &[VMWidth]) -> i32 {
    if widths.contains(&VMWidth::Lower256) {
        32
    } else if widths.contains(&VMWidth::Lower128) {
        16
    } else {
        8
    }
}

fn prologue(rt: &mut Runtime, size: i32) {
    rt.asm.push(r13).unwrap();
    rt.asm.push(r14).unwrap();
    rt.asm.push(rbp).unwrap();
    rt.asm.mov(rbp, rsp).unwrap();
    rt.asm.sub(rsp, size).unwrap();
}

fn epilogue(rt: &mut Runtime, size: i32) {
    rt.asm.add(rsp, size).unwrap();
    rt.asm.pop(rbp).unwrap();
    rt.asm.pop(r14).unwrap();
    rt.asm.pop(r13).unwrap();
}

fn compile_member(
    rt: &mut Runtime,
    widths: &[VMWidth],
    variants: &[Operation],
    inputs: &[Option<i32>],
    outputs: &[Option<i32>],
) {
    handlers::widths(rt, widths, |rt, width| {
        let index = widths.iter().position(|&value| value == width).unwrap_or(0);
        let operation = &variants[index];

        compile_body(rt, operation, width, inputs, outputs);
    });
}

fn compile_body(
    rt: &mut Runtime,
    operation: &Operation,
    width: VMWidth,
    inputs: &[Option<i32>],
    outputs: &[Option<i32>],
) {
    let operands = operation.operands();
    let flags = !operation.flags.is_empty();
    let locals = operation.locals();
    let nodes = operation.nodes();
    let produces = operation.outputs.as_ref().map_or(0, |values| values.len());
    let keys = operands + produces;

    let mut widths = vec![VMWidth::Lower64; operands];

    for node in &operation.nodes {
        if let &Node::Input(index, width) = node {
            widths[index] = width;
        }
    }

    let mut lowering = Lowering {
        nodes: &operation.nodes,
        allocator: Allocator::new(operands, locals, nodes, keys, width, flags),
        compiled: HashSet::new(),
    };

    // Decrypt each key against the immediate keystream and stash it for the edge XORs below:
    for index in 0..keys {
        let slot = lowering.allocator.offset(Slot::Key(index));
        bytecode::read_qword(rt, r13, rax);
        register::load(rt, r12, rcx, VMRegister::VImmMul);
        rt.asm.imul_2(rax, rcx).unwrap();
        register::load(rt, r12, rcx, VMRegister::VImmAdd);
        rt.asm.sub(rax, rcx).unwrap();
        rt.asm.mov(qword_ptr(rbp - slot), rax).unwrap();
    }

    for index in (0..operands).rev() {
        let slot = lowering.allocator.offset(Slot::Input(index));
        let width = widths[index];

        match width {
            VMWidth::Lower256 => {
                match inputs[index] {
                    Some(offset) => rt.asm.vmovups(ymm0, ptr(rbp - offset)).unwrap(),
                    None => scratch::load_256(rt, r12, ymm0),
                }
                let key = lowering.allocator.offset(Slot::Key(index));
                rt.asm.vbroadcastsd(ymm1, qword_ptr(rbp - key)).unwrap();
                rt.asm.vpxor(ymm0, ymm0, ymm1).unwrap();
                rt.asm.vmovups(ptr(rbp - slot), ymm0).unwrap();
            }
            VMWidth::Lower128 => {
                match inputs[index] {
                    Some(offset) => rt.asm.movups(xmm0, ptr(rbp - offset)).unwrap(),
                    None => scratch::load_128(rt, r12, xmm0),
                }
                let key = lowering.allocator.offset(Slot::Key(index));
                rt.asm.movddup(xmm1, qword_ptr(rbp - key)).unwrap();
                rt.asm.pxor(xmm0, xmm1).unwrap();

                rt.asm.movups(ptr(rbp - slot), xmm0).unwrap();
            }
            _ => {
                match inputs[index] {
                    Some(offset) => rt.asm.mov(rax, qword_ptr(rbp - offset)).unwrap(),
                    None => scratch::load(rt, r12, rax),
                }
                let key = lowering.allocator.offset(Slot::Key(index));
                rt.asm.mov(rcx, qword_ptr(rbp - key)).unwrap();
                rt.asm.xor(rax, rcx).unwrap();
                rt.asm.mov(qword_ptr(rbp - slot), rax).unwrap();
            }
        }
    }

    lowering.compile_statements(rt, &operation.statements);

    if flags {
        lowering.compile_flags(rt, &operation.flags);
    }

    lowering.allocator.dump(rt);

    lowering.allocator = Allocator::new(operands, locals, nodes, keys, width, flags);

    let Some(values) = &operation.outputs else {
        return;
    };

    for (index, &(value, store)) in values.iter().enumerate() {
        let src = lowering.compile_node(rt, value);

        match store {
            VMWidth::Lower256 if lowering.allocator.is_vector(src) => {
                lowering.allocator.copy_vector(rt, src, ymm0);
                let offset = lowering.allocator.offset(Slot::Key(operands + index));
                rt.asm.vbroadcastsd(ymm1, qword_ptr(rbp - offset)).unwrap();
                rt.asm.vpxor(ymm0, ymm0, ymm1).unwrap();

                match outputs[index] {
                    Some(offset) => rt.asm.vmovups(ptr(rbp - offset), ymm0).unwrap(),
                    None => scratch::store_256(rt, r12, ymm0),
                }
            }
            VMWidth::Lower128 if lowering.allocator.is_vector(src) => {
                lowering.allocator.copy_vector(rt, src, ymm0);

                let offset = lowering.allocator.offset(Slot::Key(operands + index));
                rt.asm.movddup(xmm1, qword_ptr(rbp - offset)).unwrap();
                rt.asm.pxor(xmm0, xmm1).unwrap();

                match outputs[index] {
                    Some(offset) => rt.asm.movups(ptr(rbp - offset), xmm0).unwrap(),
                    None => scratch::store_128(rt, r12, xmm0),
                }
            }
            _ => {
                let dst = lowering.allocator.acquire(rt, &[], &[]);
                lowering.allocator.copy_register(rt, src, dst);

                let key = lowering.allocator.acquire(rt, &[], &[dst]);
                let offset = lowering.allocator.offset(Slot::Key(operands + index));
                rt.asm.mov(key, qword_ptr(rbp - offset)).unwrap();
                rt.asm.xor(dst, key).unwrap();

                match outputs[index] {
                    Some(offset) => rt.asm.mov(qword_ptr(rbp - offset), dst).unwrap(),
                    None => scratch::store(rt, r12, dst),
                }
                lowering.allocator.spill(rt, dst);
            }
        }

        lowering.allocator.consume(src);
    }
}
