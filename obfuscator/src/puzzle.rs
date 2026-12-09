use std::fmt::Write;
use std::{mem, ptr};

use exe::{Buffer, PE, RVA};
use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Formatter, Instruction, IntelFormatter, Mnemonic,
};
use runtime::mapper::Mappable;
use runtime::runtime::{BoolDef, DataDef, FnDef, HashDef, StringDef};

use crate::engine::Engine;

const SAMPLES: usize = 8;

const MEM_COMMIT: u32 = 0x1000;
const MEM_RESERVE: u32 = 0x2000;
const MEM_RELEASE: u32 = 0x8000;
const PAGE_EXECUTE_READWRITE: u32 = 0x40;

#[link(name = "kernel32")]
extern "system" {
    fn VirtualAlloc(address: *mut u8, size: usize, allocation: u32, protect: u32) -> *mut u8;
    fn VirtualFree(address: *mut u8, size: usize, free: u32) -> i32;
}

fn samplable(code: &[u8]) -> bool {
    let mut decoder = Decoder::new(64, code, DecoderOptions::NONE);
    let mut instruction = Instruction::default();
    let mut returned = false;

    while decoder.can_decode() {
        decoder.decode_out(&mut instruction);

        match instruction.flow_control() {
            FlowControl::Next => {}
            FlowControl::Return => returned = true,
            _ => return false,
        }
    }

    returned
}

fn sample(code: &[u8]) -> Vec<(u64, u64)> {
    unsafe {
        let memory = VirtualAlloc(
            ptr::null_mut(),
            code.len(),
            MEM_COMMIT | MEM_RESERVE,
            PAGE_EXECUTE_READWRITE,
        );

        ptr::copy_nonoverlapping(code.as_ptr(), memory, code.len());

        let function: extern "win64" fn(u64) -> u64 = mem::transmute(memory);

        let output = (0..SAMPLES)
            .map(|_| {
                let x = rand::random::<u64>();
                (x, function(x))
            })
            .collect();

        VirtualFree(memory, 0, MEM_RELEASE);

        output
    }
}

fn read(engine: &Engine, rva: u64, size: usize) -> Option<Vec<u8>> {
    if size == 0 {
        return None;
    }

    let offset = engine.pe.translate(RVA(rva as u32).into()).ok()?;

    Some(engine.pe.read(offset, size).ok()?.to_vec())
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

        let start = (instruction.ip() - rva) as usize;
        let bytes = hex(&code[start..start + instruction.len()]);

        writeln!(output, "{:016X}  {bytes:<32}{line}", instruction.ip()).unwrap();
    }

    output
}

fn disassemble_stub(engine: &Engine, rva: u64) -> String {
    let Some(code) = read(engine, rva, 0x20) else {
        return String::new();
    };

    let mut decoder = Decoder::with_ip(64, &code, rva, DecoderOptions::NONE);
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

fn dispatches(engine: &Engine, regions: &[(u64, Vec<(usize, u64)>)]) -> String {
    let mut output = String::new();

    for (table, stubs) in regions {
        for &(index, stub) in stubs {
            let address = table + (index * 8) as u64;
            let delta = stub.wrapping_sub(*table);
            writeln!(output, "{address:016X}  dq 0x{delta:016X}").unwrap();
        }

        output.push('\n');

        for &(_, stub) in stubs {
            output.push_str(&disassemble_stub(engine, stub));
            output.push('\n');
        }
    }

    output
}

fn hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);

    for byte in bytes {
        write!(output, "{:02X}", byte).unwrap();
    }

    output
}

fn displacement(engine: &Engine, def: DataDef) -> u64 {
    let label = engine.rt.data_labels[&def];
    let rva = engine.rt.lookup(label);
    let bytes = read(engine, rva, 4).unwrap();
    let delta = i32::from_le_bytes(bytes.try_into().unwrap());

    (rva as i64 + delta as i64) as u64
}

fn stub(engine: &Engine, rva: u64) -> String {
    let Some(code) = read(engine, rva, 0x10) else {
        return String::new();
    };

    let mut decoder = Decoder::with_ip(64, &code, rva, DecoderOptions::NONE);
    let mut instruction = Instruction::default();
    let mut length = 0;

    while decoder.can_decode() {
        decoder.decode_out(&mut instruction);
        length += instruction.len();

        if matches!(
            instruction.flow_control(),
            FlowControl::Call | FlowControl::IndirectCall
        ) {
            break;
        }
    }

    disassemble(&code[..length], rva)
}

fn entry(engine: &Engine, blocks: &[(u32, u32, Vec<u8>)]) -> String {
    let mut output = String::new();

    output.push_str("## Entry\n\n```\n");

    for (rva, _, _) in blocks {
        output.push_str(&stub(engine, *rva as u64));
    }

    output.push_str("```\n");

    output
}

fn io(blocks: &[(u32, u32, Vec<u8>)]) -> String {
    let mut output = String::new();

    for (rva, _, code) in blocks {
        if !samplable(code) {
            continue;
        }

        write!(output, "\n### {rva:08X}\n\n```\n").unwrap();

        for (input, result) in sample(code) {
            writeln!(output, "{input:016X} -> {result:016X}").unwrap();
        }

        output.push_str("```\n");
    }

    output
}

fn data(engine: &Engine) -> String {
    let mut output = String::new();

    for &def in DataDef::VARIANTS.iter() {
        let Some(&label) = engine.rt.data_labels.get(&def) else {
            continue;
        };

        let rva = engine.rt.lookup(label);
        let size = engine.rt.size(label) as usize;

        if rva == 0 || size == 0 {
            continue;
        }

        write!(output, "\n### {rva:08X}\n\n```\n").unwrap();

        if let Some(bytes) = read(engine, rva, size) {
            output.push_str(&hex(&bytes));
        }

        output.push_str("\n```\n");
    }

    for &def in StringDef::VARIANTS.iter() {
        let Some(&label) = engine.rt.string_labels.get(&def) else {
            continue;
        };

        let rva = engine.rt.lookup(label);
        let Some(bytes) = engine.rt.string_bytes(def) else {
            continue;
        };

        if rva == 0 {
            continue;
        }

        write!(output, "\n### {rva:08X}\n\n```\n{}\n```\n", hex(bytes)).unwrap();
    }

    for &def in BoolDef::VARIANTS.iter() {
        let Some(&label) = engine.rt.bool_labels.get(&def) else {
            continue;
        };

        let rva = engine.rt.lookup(label);
        let Some(value) = engine.rt.bool_value(def) else {
            continue;
        };

        if rva == 0 {
            continue;
        }

        write!(output, "\n### {rva:08X}\n\n```\n{:02X}\n```\n", value as u8).unwrap();
    }

    for &def in HashDef::VARIANTS.iter() {
        let Some(&label) = engine.rt.hash_labels.get(&def) else {
            continue;
        };

        let rva = engine.rt.lookup(label);
        let Some(value) = engine.rt.hash_value(def) else {
            continue;
        };

        if rva == 0 {
            continue;
        }

        write!(
            output,
            "\n### {rva:08X}\n\n```\n{}\n```\n",
            hex(&value.to_le_bytes())
        )
        .unwrap();
    }

    output
}

fn functions(engine: &Engine) -> String {
    let mut output = String::new();

    for &def in FnDef::VARIANTS.iter() {
        let Some((rva, size)) = engine.rt.function_region(def) else {
            continue;
        };

        let Some(code) = read(engine, rva, size as usize) else {
            continue;
        };

        let mut text = disassemble(&code, rva);

        text.push('\n');

        text.push_str(&dispatches(engine, &engine.rt.function_dispatches(def)));

        write!(output, "\n### {rva:08X}\n\n```\n{text}```\n").unwrap();
    }

    output
}

fn compounds(engine: &Engine) -> String {
    let mut output = String::new();

    for index in 0..engine.rt.compounds.len() {
        let Some((rva, size)) = engine.rt.compound_region(index) else {
            continue;
        };

        let Some(code) = read(engine, rva, size as usize) else {
            continue;
        };

        let mut text = disassemble(&code, rva);
        text.push_str(&dispatches(engine, &engine.rt.compound_dispatches(index)));

        write!(output, "\n### {rva:08X}\n\n```\n{text}```\n").unwrap();
    }

    output
}

pub(super) fn dump(engine: &Engine, blocks: &[(u32, u32, Vec<u8>)]) -> String {
    let base = displacement(engine, DataDef::VmCodeStart);
    let end = displacement(engine, DataDef::VmCodeEnd);

    let region = read(engine, base, (end - base) as usize).unwrap_or_default();

    let mut output = String::new();

    output.push_str(
        "# Puzzle\n\nRecover the original algorithm concealed in the bytecode and executed by the interpreter.\n\n",
    );

    output.push_str(&entry(engine, blocks));

    output.push_str("\n## IO\n");
    output.push_str(&io(blocks));

    write!(output, "\n## Bytecode\n\n{base:08X}\n\n```\n").unwrap();
    output.push_str(&hex(&region));
    output.push_str("\n```\n");

    output.push_str("\n## Data\n");
    output.push_str(&data(engine));

    output.push_str("\n## Functions\n");
    output.push_str(&functions(engine));

    output.push_str("\n## Compounds\n");
    output.push_str(&compounds(engine));

    output
}
