use std::collections::{HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};

use std::{fs, i32, slice};

use crate::engine::Engine;
use crate::protections::virtualization::crypt::Cipher;
use crate::protections::Protection;
use crate::puzzle;
use exe::{Buffer, SectionCharacteristics};
use exe::{PE, RVA};
use iced_x86::code_asm::{dword_ptr, rsp, CodeAssembler};
use iced_x86::Mnemonic;
use logger::{debug, info};
use rand::rngs::StdRng;
use rand::SeedableRng;
use runtime::runtime::{DataDef, FnDef};
use runtime::vm::bytecode::{self};
use runtime::vm::encoders::Encode;
use runtime::{VM_DISPATCH_SIZE, VM_REDIRECT_SIZE, VM_TRAMPOLINE_SIZE};

mod attestation;
pub mod compress;
pub mod crypt;
#[cfg(debug_assertions)]
mod debug;
pub mod language;
pub mod packer;

#[derive(Clone, Copy, Default)]
struct TableEntry {
    exit: u32,
    entry: u32,
    offset: u32,
}

impl TableEntry {
    fn new(rva: u32, size: usize, return_address: i32, offset: u32) -> Self {
        Self {
            exit: (rva as i64 + size as i64 - return_address as i64) as u32,
            entry: (rva as i64 - return_address as i64) as u32,
            offset,
        }
    }
}

impl From<TableEntry> for [u8; size_of::<TableEntry>()] {
    fn from(entry: TableEntry) -> Self {
        let mut bytes = [0u8; size_of::<TableEntry>()];
        bytes[0..4].copy_from_slice(&entry.exit.to_le_bytes());
        bytes[4..8].copy_from_slice(&entry.entry.to_le_bytes());
        bytes[8..12].copy_from_slice(&entry.offset.to_le_bytes());
        bytes
    }
}

fn resolve(engine: &Engine, def: DataDef) -> (u32, usize) {
    let rva = engine.rt.lookup(engine.rt.data_labels[&def]) as u32;
    let offset = engine.pe.translate(RVA(rva).into()).unwrap();
    (rva, offset)
}

fn write_displacement(engine: &mut Engine, def: DataDef, value: u32) {
    let (rva, offset) = resolve(engine, def);
    let displacement = (value as i64 - rva as i64) as i32;
    engine
        .pe
        .write(offset, &displacement.to_le_bytes())
        .unwrap();
}

fn write_entry(engine: &mut Engine, index: usize, entry: TableEntry) {
    let (_, offset) = resolve(engine, DataDef::VmTable);
    let bytes = <[u8; size_of::<TableEntry>()]>::from(entry);
    engine
        .pe
        .write(offset + index * size_of::<TableEntry>(), &bytes)
        .unwrap();
}

fn write_trampoline(engine: &mut Engine, redirect: usize, bytes: &[u8]) {
    let (_, offset) = resolve(engine, DataDef::VmTrampolines);
    engine
        .pe
        .write(offset + redirect * VM_REDIRECT_SIZE, bytes)
        .unwrap();
}

#[derive(Default)]
pub struct Virtualization {
    programs: Vec<Vec<u8>>,
    groups: Vec<Vec<u32>>,
    virtualized: HashMap<u32, usize>,
    redirects: HashMap<u32, usize>,
    duplicates: usize,
    blocked: usize,
    missing: HashMap<Mnemonic, usize>,
}

fn compile(
    engine: &mut Engine,
    operations: Vec<Box<dyn Encode>>,
    offset: u64,
    attestation: bool,
) -> Vec<u8> {
    let state = engine.rt.keys.initializer;

    let transformed = if engine.args.verbose {
        let (transformed, snapshots) = bytecode::transform_with_snapshots(
            &mut engine.rt,
            operations,
            offset,
            attestation,
            Some(&mut StdRng::seed_from_u64(state)),
        );

        let label = if attestation {
            "PROGRAM"
        } else {
            "ATTESTATION"
        };

        debug!("{} @ 0x{:08X}:\n{}", label, offset, snapshots);

        transformed
    } else {
        bytecode::transform(
            &mut engine.rt,
            operations,
            offset,
            attestation,
            Some(&mut StdRng::seed_from_u64(state)),
        )
    };

    let mut bytes = bytecode::assemble(&mut engine.rt, &transformed);

    let cipher = Cipher::new(engine.rt.keys.multiplier, engine.rt.keys.addend);
    cipher.encrypt_block(&mut bytes, 0, 0);
    cipher.decrypt_payload(&mut bytes, 0, 0);

    bytes
}

fn compile_attestation(
    engine: &mut Engine,
    operations: Vec<Box<dyn Encode>>,
    offset: u64,
) -> Vec<u8> {
    compile(engine, operations, offset, false)
}

fn compile_program(engine: &mut Engine, operations: Vec<Box<dyn Encode>>, offset: u64) -> Vec<u8> {
    compile(engine, operations, offset, true)
}

fn create_attestation(engine: &mut Engine, base: u64) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut expected = 0;

    let service = attestation::service(engine, &mut expected);

    let attest = attestation::attest(engine, engine.rt.keys.secret, expected);
    let derive = attestation::derive(engine, engine.rt.keys.secret, expected);

    let attest = compile_attestation(engine, attest, base);
    let derive = compile_attestation(engine, derive, base + attest.len() as u64);
    let service = compile_attestation(
        engine,
        service,
        base + attest.len() as u64 + derive.len() as u64,
    );

    (attest, derive, service)
}

fn create_bytecode(engine: &mut Engine, programs: &[Vec<u8>]) -> (u32, Vec<u32>) {
    let mut code = Vec::new();

    let mut offsets = Vec::with_capacity(programs.len());

    for bytes in programs {
        offsets.push(code.len() as u32);
        code.extend_from_slice(bytes);
    }

    let boundary = code.len();

    let (attest, derive, service) = create_attestation(engine, boundary as u64);

    let cipher = Cipher::new(engine.rt.keys.multiplier, engine.rt.keys.addend);

    let region = [attest.as_slice(), derive.as_slice(), service.as_slice()].concat();
    let hash = crypt::derive_hash(&region, engine.rt.keys.multiplier, engine.rt.keys.addend);

    let secret = engine.rt.keys.secret ^ hash;

    let mut key = engine.rt.keys.initializer;

    let mut position = 0;

    for bytes in programs {
        let block = &mut code[position..position + bytes.len()];

        cipher.encrypt_payload(block, key, secret);

        key = crypt::derive_key(block);

        position += bytes.len();
    }

    code.extend_from_slice(&attest);
    code.extend_from_slice(&derive);
    code.extend_from_slice(&service);

    let section = engine.create_section(
        Some("☠️"),
        &code,
        SectionCharacteristics::CNT_INITIALIZED_DATA
            | SectionCharacteristics::MEM_READ
            | SectionCharacteristics::MEM_WRITE,
    );

    let base = section.virtual_address.0;

    write_displacement(engine, DataDef::VmCodeStart, base);
    write_displacement(engine, DataDef::VmCodeEnd, base + code.len() as u32);
    write_displacement(engine, DataDef::VmAttestationAttest, base + boundary as u32);
    write_displacement(
        engine,
        DataDef::VmAttestationDerive,
        base + (boundary + attest.len()) as u32,
    );
    write_displacement(
        engine,
        DataDef::VmAttestationService,
        base + (boundary + derive.len() + attest.len()) as u32,
    );

    (base, offsets)
}

impl Protection for Virtualization {
    fn initialize(&mut self, engine: &mut Engine) {
        let mut log = Vec::new();

        let mut table = Vec::new();

        let mut lookup = HashMap::new();

        let mut code = Vec::new();

        let cipher = Cipher::new(engine.rt.keys.multiplier, engine.rt.keys.addend);

        let mut operations = Vec::new();

        'outer: for block in &mut engine.blocks {
            if block.size < VM_TRAMPOLINE_SIZE {
                continue;
            }

            let lifted = match bytecode::lift(&mut engine.rt.mapper, &block.instructions) {
                Some(ops) if !ops.is_empty() => ops,
                _ => {
                    self.blocked += 1;

                    let mut seen = HashSet::new();

                    for instruction in &block.instructions {
                        let mnemonic = instruction.mnemonic();

                        if !seen.insert(mnemonic) {
                            continue;
                        }

                        if bytecode::lift(&mut engine.rt.mapper, slice::from_ref(instruction))
                            .is_none()
                        {
                            *self.missing.entry(mnemonic).or_default() += 1;
                        }
                    }
                    continue 'outer;
                }
            };

            let mut hasher = DefaultHasher::new();
            bytecode::assemble(&mut engine.rt, &lifted).hash(&mut hasher);
            let hash = hasher.finish();

            if lookup.get(&hash).is_none() {
                let index = operations.len();
                operations.push(lifted);
                self.groups.push(vec![block.rva]);
                lookup.insert(hash, index);
            } else {
                self.duplicates += 1;
                let index = lookup[&hash];
                self.groups[index].push(block.rva);
            }
        }

        for (index, operations) in operations.into_iter().enumerate() {
            let offset = code.len() as u64;

            let transformed = if engine.args.verbose {
                let (transformed, snapshots) = bytecode::transform_with_snapshots(
                    &mut engine.rt,
                    operations,
                    offset,
                    true,
                    None,
                );

                log.push((self.groups[index][0], format!("{}", snapshots)));

                transformed
            } else {
                bytecode::transform(&mut engine.rt, operations, offset, true, None)
            };

            let mut bytes = bytecode::assemble(&mut engine.rt, &transformed);

            cipher.encrypt_block(&mut bytes, 0, 0);
            cipher.decrypt_payload(&mut bytes, 0, 0);

            code.extend_from_slice(&bytes);

            self.programs.push(bytes);
        }

        for (_, group) in self.programs.iter().zip(&self.groups) {
            for &rva in group {
                let index = table.len() / size_of::<TableEntry>();
                self.virtualized.insert(rva, index);

                table.extend_from_slice(&<[u8; size_of::<TableEntry>()]>::from(
                    TableEntry::default(),
                ));
            }
        }

        // Reserve a trampoline slot for each block too small for an inline stub:
        for block in &engine.blocks {
            if self.virtualized.contains_key(&block.rva) && block.size < VM_DISPATCH_SIZE {
                self.redirects.insert(block.rva, self.redirects.len());
            }
        }

        engine.rt.define_data_bytes(
            DataDef::VmTrampolines,
            &vec![0u8; self.redirects.len() * VM_REDIRECT_SIZE],
        );

        if engine.args.verbose {
            for (rva, log) in log {
                debug!("VIRTUALIZED @ 0x{:08X}:\n{}", rva, log);
            }
        }

        engine.rt.define_data_bytes(DataDef::VmTable, &table);

        engine.rt.define_data_dword(DataDef::VmCodeStart, 0);
        engine.rt.define_data_dword(DataDef::VmCodeEnd, 0);
        engine.rt.define_data_dword(DataDef::VmAttestationAttest, 0);
        engine.rt.define_data_dword(DataDef::VmAttestationDerive, 0);
        engine
            .rt
            .define_data_dword(DataDef::VmAttestationService, 0);

        create_attestation(engine, 0);
    }

    fn apply(&self, engine: &mut Engine) {
        let (_, offsets) = create_bytecode(engine, &self.programs);

        let blocks = if engine.args.puzzle {
            engine
                .blocks
                .iter()
                .filter_map(|block| {
                    self.virtualized.get(&block.rva).map(|&index| {
                        let bytes = engine.pe.read(block.offset, block.size).unwrap().to_vec();
                        (block.rva, offsets[index], bytes)
                    })
                })
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };

        let mut table = vec![0u32; self.virtualized.len()];

        for (index, group) in self.groups.iter().enumerate() {
            for &rva in group {
                table[self.virtualized[&rva]] = offsets[index];
            }
        }

        let entry = engine.rt.lookup(engine.rt.function_labels[&FnDef::VmEntry]);

        let trampolines = engine
            .rt
            .lookup(engine.rt.data_labels[&DataDef::VmTrampolines])
            as u32;

        let multiplier = engine.rt.keys.multiplier;
        let addend = engine.rt.keys.addend;

        for i in 0..engine.blocks.len() {
            let rva = engine.blocks[i].rva;
            let size = engine.blocks[i].size;

            if !self.virtualized.contains_key(&rva) {
                continue;
            }

            let index = self.virtualized[&rva];

            let token = ((index as u64).wrapping_mul(multiplier).wrapping_add(addend) & 0x0FFFFFFF)
                as i32
                | 0x10000000;

            let mut asm = CodeAssembler::new(engine.bitness).unwrap();

            if size >= VM_DISPATCH_SIZE {
                asm.push(token).unwrap();
                asm.call(entry).unwrap();
                let first = asm.assemble(rva as u64).unwrap();

                assert!(first.len() <= VM_DISPATCH_SIZE);

                asm.reset();

                // Stub has to be assembled twice so that the runtime return address can be calculated:
                let return_address = rva as i32 + first.len() as i32;

                asm.push(token ^ return_address).unwrap();
                asm.call(entry).unwrap();
                let second = asm.assemble(rva as u64).unwrap();

                assert_eq!(first.len(), second.len());

                write_entry(
                    engine,
                    index,
                    TableEntry::new(rva, size, return_address, table[index]),
                );

                engine.replace(i, &second);
            } else {
                let redirect = self.redirects[&rva];
                let redirect_rva = trampolines + (redirect * VM_REDIRECT_SIZE) as u32;

                let return_address = (redirect_rva + VM_REDIRECT_SIZE as u32) as i32;

                asm.mov(dword_ptr(rsp), token ^ return_address).unwrap();
                asm.call(entry).unwrap();
                let dispatch = asm.assemble(redirect_rva as u64).unwrap();

                assert_eq!(dispatch.len(), VM_REDIRECT_SIZE);

                write_trampoline(engine, redirect, &dispatch);
                write_entry(
                    engine,
                    index,
                    TableEntry::new(rva, size, return_address, table[index]),
                );

                asm.reset();

                asm.call(redirect_rva as u64).unwrap();
                let branch = asm.assemble(rva as u64).unwrap();

                assert!(branch.len() <= size);

                engine.replace(i, &branch);
            }
        }

        info!(
            "VIRTUALIZED: {}/{} blocks ({:.2}%) [duplicates: {}]",
            self.virtualized.len(),
            engine.blocks.len(),
            (self.virtualized.len() as f64 / engine.blocks.len().max(1) as f64) * 100.0,
            self.duplicates
        );

        if self.blocked > 0 {
            info!(
                "MISSING: {}/{} blocks ({:.2}%)",
                self.blocked,
                engine.blocks.len(),
                (self.blocked as f64 / engine.blocks.len().max(1) as f64) * 100.0
            );

            let mut causes = self.missing.iter().collect::<Vec<(&Mnemonic, &usize)>>();
            causes.sort_by(|a, b| b.1.cmp(a.1));

            for (mnemonic, count) in causes {
                info!("{}{} x {:?}", " ".repeat(4), count, mnemonic);
            }
        }

        if engine.args.puzzle {
            let puzzle = puzzle::dump(engine, &blocks);
            let path = engine.args.input.with_extension("md");
            fs::write(&path, puzzle).unwrap();
            info!("Wrote puzzle to '{}'", path.display());
        }
    }
}
