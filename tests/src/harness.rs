use std::slice;
use std::{env, fmt::Write as _, fs, path::PathBuf};

use iced_x86::{
    Code, Decoder, DecoderOptions, Formatter, Instruction, IntelFormatter, Mnemonic, Register,
};
use runtime::mapper::Mappable;
use runtime::vm::bytecode::{self, VMCode, VMReg};
use runtime::vm::handlers::handler;

use crate::constants::baseline;
use crate::{decrypt_payload, encrypt_block, Executor};

const WORK: [(Register, VMReg); 7] = [
    (Register::RAX, VMReg::Rax),
    (Register::RCX, VMReg::Rcx),
    (Register::RDX, VMReg::Rdx),
    (Register::R8, VMReg::R8),
    (Register::R9, VMReg::R9),
    (Register::R10, VMReg::R10),
    (Register::R11, VMReg::R11),
];

const INPUT: usize = 1;
const OUTPUT: usize = 0;

const ROUNDS: usize = 6;
const SOLVED: usize = 8;

#[derive(Clone, Copy)]
enum Bin {
    Add,
    Sub,
    Xor,
    And,
    Or,
    Mul,
}

#[derive(Clone, Copy)]
enum Shift {
    Shl,
    Shr,
    Sar,
    Rol,
    Ror,
}

#[derive(Clone, Copy)]
enum Unary {
    Not,
    Neg,
    Bswap,
}

#[derive(Clone, Copy)]
enum Op {
    Imm(usize, u64),
    Bin(Bin, usize, usize),
    Shift(Shift, usize, u32),
    Unary(Unary, usize),
}

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed ^ 0xA0761D6478BD642F)
    }

    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E3779B97F4A7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: u32) -> u32 {
        (self.next() % bound as u64) as u32
    }

    fn reg(&mut self) -> usize {
        self.below(WORK.len() as u32) as usize
    }
}

fn generate(seed: u64) -> Vec<Op> {
    let mut salt = 0u64;

    loop {
        let ops = build(seed.wrapping_add(salt));

        if salt >= 256 || avalanche(&ops) >= 26.0 {
            return ops;
        }

        salt += 1;
    }
}

fn avalanche(ops: &[Op]) -> f64 {
    let mut rng = Rng::new(0xA5A5_5A5A);
    let mut total = 0u64;
    let mut count = 0u64;

    for _ in 0..16 {
        let base = rng.next();
        let output = evaluate(ops, base);

        for bit in 0..64 {
            let flipped = evaluate(ops, base ^ (1u64 << bit));
            total += (output ^ flipped).count_ones() as u64;
            count += 1;
        }
    }

    total as f64 / count as f64
}

fn build(seed: u64) -> Vec<Op> {
    let mut rng = Rng::new(seed);
    let mut ops = Vec::new();

    for register in 0..WORK.len() {
        if register != INPUT {
            ops.push(Op::Imm(register, rng.next()));
        }
    }

    for register in 0..WORK.len() {
        if register != INPUT {
            let bin = if register & 1 == 0 {
                Bin::Xor
            } else {
                Bin::Add
            };

            ops.push(Op::Bin(bin, register, INPUT));
        }
    }

    for _ in 0..ROUNDS {
        let op = match rng.below(4) {
            0 => {
                let bin = match rng.below(7) {
                    0 => Bin::Add,
                    1 => Bin::Sub,
                    2 => Bin::Xor,
                    3 => Bin::And,
                    4 => Bin::Or,
                    _ => Bin::Mul,
                };

                Op::Bin(bin, rng.reg(), rng.reg())
            }
            1 => {
                let shift = match rng.below(5) {
                    0 => Shift::Shl,
                    1 => Shift::Shr,
                    2 => Shift::Sar,
                    3 => Shift::Rol,
                    _ => Shift::Ror,
                };

                Op::Shift(shift, rng.reg(), 1 + rng.below(63))
            }
            2 => {
                let unary = match rng.below(3) {
                    0 => Unary::Not,
                    1 => Unary::Neg,
                    _ => Unary::Bswap,
                };

                Op::Unary(unary, rng.reg())
            }
            _ => {
                let mut register = rng.reg();

                while register == INPUT {
                    register = rng.reg();
                }

                Op::Imm(register, rng.next())
            }
        };

        ops.push(op);
    }

    for register in 0..WORK.len() {
        if register != OUTPUT {
            ops.push(Op::Bin(Bin::Xor, OUTPUT, register));
        }
    }

    ops
}

fn evaluate(ops: &[Op], input: u64) -> u64 {
    let mut registers = [0u64; WORK.len()];
    registers[INPUT] = input;

    for &op in ops {
        match op {
            Op::Imm(dst, value) => registers[dst] = value,
            Op::Bin(bin, dst, src) => {
                let a = registers[dst];
                let b = registers[src];

                registers[dst] = match bin {
                    Bin::Add => a.wrapping_add(b),
                    Bin::Sub => a.wrapping_sub(b),
                    Bin::Xor => a ^ b,
                    Bin::And => a & b,
                    Bin::Or => a | b,
                    Bin::Mul => a.wrapping_mul(b),
                };
            }
            Op::Shift(shift, dst, amount) => {
                let a = registers[dst];
                let amount = amount & 63;

                registers[dst] = match shift {
                    Shift::Shl => a.wrapping_shl(amount),
                    Shift::Shr => a.wrapping_shr(amount),
                    Shift::Sar => ((a as i64) >> amount) as u64,
                    Shift::Rol => a.rotate_left(amount),
                    Shift::Ror => a.rotate_right(amount),
                };
            }
            Op::Unary(unary, dst) => {
                let a = registers[dst];

                registers[dst] = match unary {
                    Unary::Not => !a,
                    Unary::Neg => a.wrapping_neg(),
                    Unary::Bswap => a.swap_bytes(),
                };
            }
        }
    }

    registers[OUTPUT]
}

fn emit(ops: &[Op]) -> Vec<Instruction> {
    ops.iter()
        .map(|&op| match op {
            Op::Imm(dst, value) => {
                Instruction::with2(Code::Mov_r64_imm64, WORK[dst].0, value).unwrap()
            }
            Op::Bin(bin, dst, src) => {
                let code = match bin {
                    Bin::Add => Code::Add_r64_rm64,
                    Bin::Sub => Code::Sub_r64_rm64,
                    Bin::Xor => Code::Xor_r64_rm64,
                    Bin::And => Code::And_r64_rm64,
                    Bin::Or => Code::Or_r64_rm64,
                    Bin::Mul => Code::Imul_r64_rm64,
                };

                Instruction::with2(code, WORK[dst].0, WORK[src].0).unwrap()
            }
            Op::Shift(shift, dst, amount) => {
                let code = match shift {
                    Shift::Shl => Code::Shl_rm64_imm8,
                    Shift::Shr => Code::Shr_rm64_imm8,
                    Shift::Sar => Code::Sar_rm64_imm8,
                    Shift::Rol => Code::Rol_rm64_imm8,
                    Shift::Ror => Code::Ror_rm64_imm8,
                };

                Instruction::with2(code, WORK[dst].0, amount & 63).unwrap()
            }
            Op::Unary(unary, dst) => {
                let code = match unary {
                    Unary::Not => Code::Not_rm64,
                    Unary::Neg => Code::Neg_rm64,
                    Unary::Bswap => Code::Bswap_r64,
                };

                Instruction::with1(code, WORK[dst].0).unwrap()
            }
        })
        .collect()
}

struct Capture {
    bytes: Vec<u8>,
    handlers: Vec<(u8, String)>,
    compound: u8,
    compounds: Vec<(usize, String)>,
    entry: Vec<(u64, u64)>,
    input: u64,
    output: u64,
}

fn capture(ops: &[Op]) -> Capture {
    let instructions = emit(ops);

    let mut executor = Executor::new();

    let lifted = bytecode::lift(&instructions).expect("generated program is not liftable");
    let transformed = bytecode::transform(&mut executor.rt, lifted, 0, None);

    let bytes = bytecode::assemble(&mut executor.rt, &transformed);

    let mut block = bytes.clone();
    encrypt_block(&mut block);
    decrypt_payload(&mut block);

    let probe = 0x123456789ABCDEFu64;

    let enumulated = executor.run_virtual(baseline().with(VMReg::Rcx, probe), &block);

    assert_eq!(
        enumulated.registers[&VMReg::Rax],
        evaluate(ops, probe),
        "virtual machine disagrees with the reference evaluator"
    );

    let input = executor.rt.mapper.index(VMReg::Rcx) as u64 * 8;
    let output = executor.rt.mapper.index(VMReg::Rax) as u64 * 8;

    let compound = executor.rt.mapper.index(VMCode::Compound);

    let mut required = VMCode::VARIANTS
        .iter()
        .copied()
        .filter(|op| executor.rt.handlers.contains(op) && !matches!(*op, VMCode::Compound))
        .collect::<Vec<VMCode>>();

    required.sort_by_key(|&op| executor.rt.mapper.index(op));

    let base = executor.memory as u64;

    let mut handlers = Vec::new();

    for op in required {
        let byte = executor.rt.mapper.index(op);

        let Some((rva, size)) = executor.rt.function_region(handler(op)) else {
            continue;
        };

        let start = (rva - base) as usize;
        let code = unsafe {
            slice::from_raw_parts((executor.memory as *const u8).add(start), size as usize)
        };

        let mut text = disassemble(code, rva);
        text.push_str(&dispatches(&executor.rt.function_dispatches(handler(op))));

        handlers.push((byte, text));
    }

    let mut compounds = Vec::new();

    for index in 0..executor.rt.compounds.len() {
        let Some((rva, size)) = executor.rt.compound_region(index) else {
            continue;
        };

        let start = (rva - base) as usize;
        let code = unsafe {
            slice::from_raw_parts((executor.memory as *const u8).add(start), size as usize)
        };

        let mut text = disassemble(code, rva);
        text.push_str(&dispatches(&executor.rt.compound_dispatches(index)));

        compounds.push((index, text));
    }

    let mut entry = executor
        .entry
        .iter()
        .enumerate()
        .map(|(slot, &value)| (slot as u64 * 8, value))
        .collect::<Vec<(u64, u64)>>();

    entry[executor.rt.mapper.index(VMReg::VImmAdd) as usize].1 = 0;
    entry[executor.rt.mapper.index(VMReg::VImmMul) as usize].1 = 1;

    Capture {
        bytes,
        handlers,
        compound,
        compounds,
        entry,
        input,
        output,
    }
}

fn disassemble(code: &[u8], rva: u64) -> String {
    let mut decoder = Decoder::with_ip(64, code, rva, DecoderOptions::NONE);
    let mut formatter = IntelFormatter::new();
    let mut instruction = Instruction::default();
    let mut line = String::new();
    let mut output = String::new();

    while decoder.can_decode() {
        decoder.decode_out(&mut instruction);
        line.clear();
        formatter.format(&instruction, &mut line);
        writeln!(output, "{:016X}  {line}", instruction.ip()).unwrap();
    }

    output
}

fn dispatches(regions: &[(u64, Vec<(usize, u64)>)]) -> String {
    let mut output = String::new();

    for (table, stubs) in regions {
        for &(index, stub) in stubs {
            let address = table + (index * 8) as u64;
            let delta = stub.wrapping_sub(*table);
            writeln!(output, "{address:016X}  dq 0x{delta:016X}").unwrap();
        }

        for &(_, stub) in stubs {
            output.push_str(&disassemble_stub(stub));
        }
    }

    output
}

fn disassemble_stub(rva: u64) -> String {
    let code = unsafe { slice::from_raw_parts(rva as *const u8, 0x20) };
    let mut decoder = Decoder::with_ip(64, code, rva, DecoderOptions::NONE);
    let mut instruction = Instruction::default();
    let mut length = 0;

    while decoder.can_decode() {
        decoder.decode_out(&mut instruction);
        length += instruction.len();

        if instruction.mnemonic() == Mnemonic::Jmp {
            break;
        }
    }

    disassemble(&code[..length], rva)
}

fn inputs(seed: u64) -> Rng {
    Rng::new(seed)
}

fn hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);

    for byte in bytes {
        write!(output, "{:02X}", byte).unwrap();
    }

    output
}

fn render_puzzle(seed: u64, ops: &[Op], capture: &Capture) -> String {
    let mut rng = inputs(seed ^ 0xD1CE);

    let mut pairs = Vec::new();

    for _ in 0..SOLVED {
        pairs.push(rng.next());
    }

    let mut output = String::new();

    write!(
        output,
        "## State\n\nI=[r12+0x{:X}]\nO=[r12+0x{:X}]\n\n```\n",
        capture.input, capture.output
    )
    .unwrap();

    for (offset, value) in &capture.entry {
        writeln!(output, "[r12+0x{offset:X}]=0x{value:X}").unwrap();
    }

    output.push_str("```\n");

    write!(
        output,
        "\n## Bytecode\n\n```\n{}\n```\n",
        hex(&capture.bytes)
    )
    .unwrap();

    output.push_str("\n## I/O\n\n```\n");

    for &input in &pairs {
        writeln!(output, "f({:X}) = {:X}", input, evaluate(ops, input)).unwrap();
    }

    output.push_str("```\n");

    output.push_str("\n## Handlers\n");

    for (byte, code) in &capture.handlers {
        write!(output, "\n### 0x{byte:02X}\n\n```\n{code}```\n").unwrap();
    }

    for (index, code) in &capture.compounds {
        write!(
            output,
            "\n### 0x{:02X}{index:X}\n\n```\n{code}```\n",
            capture.compound
        )
        .unwrap();
    }

    output
}

fn render_solution(ops: &[Op]) -> String {
    let mut output = String::new();

    writeln!(
        output,
        "// 64-bit wrapping arithmetic, r{INPUT} = input, result in r{OUTPUT}"
    )
    .unwrap();
    writeln!(output, "r{INPUT} = x").unwrap();

    for &op in ops {
        match op {
            Op::Imm(dst, value) => {
                writeln!(output, "r{dst} = 0x{value:X}").unwrap();
            }
            Op::Bin(bin, dst, src) => {
                let operator = match bin {
                    Bin::Add => "+=",
                    Bin::Sub => "-=",
                    Bin::Xor => "^=",
                    Bin::And => "&=",
                    Bin::Or => "|=",
                    Bin::Mul => "*=",
                };

                writeln!(output, "r{dst} {operator} r{src}").unwrap();
            }
            Op::Shift(shift, dst, amount) => {
                let line = match shift {
                    Shift::Shl => format!("r{dst} <<= {amount}"),
                    Shift::Shr => format!("r{dst} >>= {amount}"),
                    Shift::Sar => format!("r{dst} = sar(r{dst}, {amount})"),
                    Shift::Rol => format!("r{dst} = rol(r{dst}, {amount})"),
                    Shift::Ror => format!("r{dst} = ror(r{dst}, {amount})"),
                };

                writeln!(output, "{line}").unwrap();
            }
            Op::Unary(unary, dst) => {
                let line = match unary {
                    Unary::Not => format!("r{dst} = ~r{dst}"),
                    Unary::Neg => format!("r{dst} = -r{dst}"),
                    Unary::Bswap => format!("r{dst} = bswap(r{dst})"),
                };

                writeln!(output, "{line}").unwrap();
            }
        }
    }

    writeln!(output, "return r{OUTPUT}").unwrap();

    output
}

#[test]
fn create_puzzles() {
    let Ok(request) = env::var("BINSAFE_CREATE_PUZZLES") else {
        return;
    };

    let count = request.parse::<u64>().unwrap_or(1);
    let base = env::var("BINSAFE_SEED")
        .ok()
        .and_then(|value| u64::from_str_radix(value.trim_start_matches("0x"), 16).ok())
        .unwrap_or(0xC0FFEE);

    let directory = env::var("BINSAFE_PUZZLES")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("puzzles"));
    fs::create_dir_all(&directory).unwrap();

    for index in 0..count {
        let seed = base.wrapping_add(index.wrapping_mul(0x9E3779B97F4A7C15));
        let ops = generate(seed);
        let capture = capture(&ops);

        let puzzle = render_puzzle(seed, &ops, &capture);
        let solution = render_solution(&ops);

        fs::write(directory.join(format!("puzzle_{seed:016X}.md")), puzzle).unwrap();
        fs::write(
            directory.join(format!("solution_{seed:016X}.txt")),
            solution,
        )
        .unwrap();

        println!("wrote puzzle {seed:016X}");
    }
}

#[test]
fn grade_puzzle() {
    let (Ok(solution_path), Ok(answer_path)) = (
        env::var("BINSAFE_GRADE_SOLUTION"),
        env::var("BINSAFE_GRADE_ANSWER"),
    ) else {
        return;
    };

    let solution = fs::read_to_string(&solution_path).unwrap();
    let answer = fs::read_to_string(&answer_path).unwrap();

    let truth = solution
        .lines()
        .filter_map(|line| u64::from_str_radix(line.trim(), 16).ok())
        .collect::<Vec<u64>>();

    let predicted = answer
        .lines()
        .filter_map(|line| line.split_whitespace().last())
        .filter_map(|value| u64::from_str_radix(value.trim_start_matches("0x"), 16).ok())
        .collect::<Vec<u64>>();

    let correct = truth.iter().zip(&predicted).filter(|(a, b)| a == b).count();

    println!("score {correct}/{}", truth.len());
}
