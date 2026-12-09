use exe::{
    Address, Buffer, CCharString, FileCharacteristics, ImageDOSHeader, ImageDataDirectory,
    ImageDirectoryEntry, ImageNTHeaders64, ImageOptionalHeader64, ImageSectionHeader,
    ImageTLSDirectory64, ImportData, ImportDirectory, RelocationDirectory, RelocationValue,
    SectionCharacteristics, TLSCharacteristics, VecPE, PE, RVA, VA64,
};
use logger::info;
use runtime::{
    runtime::{DataDef, FnDef, ImportDef},
    vm::{
        bytecode::{VMRegister, VMSegment, VMWidth},
        encoders::{store_memory::StoreMemory, Encode},
    },
};
use std::mem::offset_of;

use crate::protections::virtualization::{compile, language::*};
use crate::protections::virtualization::{
    compile_attestation, compile_programs, compress::compress,
};
use crate::protections::virtualization::{resolve, write_displacement};
use crate::protections::Protection;
use crate::{engine::Engine, exceptions::RuntimeFunction};

const SIZE_OF_HEADERS: usize = 0x400;

const MEM_COMMIT: u64 = 0x1000;
const MEM_RESERVE: u64 = 0x2000;

const COMPRESSION_FORMAT_LZNT1: u64 = 0x0002;

const DLL_PROCESS_ATTACH: u64 = 1;

const RELOCATIONS_SIZE: usize = 16;

const PAGE_NOACCESS: u64 = 0x01;
const PAGE_READONLY: u64 = 0x02;
const PAGE_READWRITE: u64 = 0x04;
const PAGE_EXECUTE: u64 = 0x10;
const PAGE_EXECUTE_READ: u64 = 0x20;
const PAGE_EXECUTE_READWRITE: u64 = 0x40;

enum Symbol {
    Name(u32),
    Ordinal(u16),
}

struct Section {
    rva: u32,
    virtual_size: u32,
    offset: u32,
    size: u32,
    packed: u32,
    characteristics: SectionCharacteristics,
}

struct Import {
    slot: u32,
    module: u32,
    symbol: Symbol,
}

#[derive(Default)]
struct Image {
    size: u64,
    base: u64,
    entrypoint: u32,
    exceptions_rva: u32,
    exceptions_size: u32,
    subsystem: u16,
    header: Vec<u8>,
    blob: Vec<u8>,
    sections: Vec<Section>,
    relocations: Vec<u32>,
    tls: Option<Tls>,
    names: Vec<u8>,
    imports: Vec<Import>,
}

struct Tls {
    callbacks: Vec<u32>,
    template: Vec<u8>,
    zerofill: u32,
    index_address: u32,
}

fn generate_header(sections: &[Section]) -> Vec<u8> {
    let mut pe =
        VecPE::new_disk(SIZE_OF_HEADERS + sections.len() * size_of::<ImageSectionHeader>());

    pe.write_val(0, &ImageDOSHeader::default()).unwrap();

    let e_lfanew = pe.e_lfanew().unwrap();

    let mut headers = ImageNTHeaders64::default();
    headers.file_header.number_of_sections = sections.len() as u16;
    headers.file_header.size_of_optional_header = size_of::<ImageOptionalHeader64>() as u16;

    pe.write_val(e_lfanew.0 as usize, &headers).unwrap();

    let table = e_lfanew.0 as usize + size_of::<ImageNTHeaders64>();

    for (index, section) in sections.iter().enumerate() {
        let mut entry = ImageSectionHeader::default();
        entry.virtual_size = section.virtual_size;
        entry.virtual_address = RVA(section.rva);
        pe.write_val(table + index * size_of::<ImageSectionHeader>(), &entry)
            .unwrap();
    }

    pe.as_slice()[..table + sections.len() * size_of::<ImageSectionHeader>()].to_vec()
}

impl Image {
    fn new(pe: &VecPE) -> Self {
        let base = pe.get_image_base().unwrap();
        let size = pe.calculate_memory_size().unwrap() as u64;
        let entrypoint = pe.get_entrypoint().unwrap().0;
        let subsystem = pe.get_nt_headers_64().unwrap().optional_header.subsystem;

        let (exceptions_rva, exceptions_size) = pe
            .get_data_directory(ImageDirectoryEntry::Exception)
            .map(|directory| (directory.virtual_address.0, directory.size))
            .unwrap_or((0, 0));

        let mut blob = Vec::new();

        let mut sections = Vec::new();

        for section in pe.get_section_table().unwrap() {
            let raw = section.read(pe).unwrap();
            let compressed = compress(raw);

            let offset = blob.len() as u32;

            blob.extend_from_slice(&compressed);

            sections.push(Section {
                rva: section.virtual_address.0,
                virtual_size: section.virtual_size,
                offset,
                size: raw.len() as u32,
                packed: compressed.len() as u32,
                characteristics: section.characteristics,
            });
        }

        let header = generate_header(&sections);

        let mut relocations = Vec::new();

        if let Ok(directory) = RelocationDirectory::parse(pe) {
            if let Ok(entries) = directory.relocations(pe, base) {
                for (rva, value) in entries {
                    if matches!(value, RelocationValue::Relocation64(_)) {
                        relocations.push(rva.0);
                    }
                }
            }
        }

        relocations.sort_unstable();

        let tls = ImageTLSDirectory64::parse(pe).ok().map(|directory| {
            let mut callbacks = Vec::new();

            if let Ok(entries) = directory.get_callbacks(pe) {
                for entry in entries {
                    callbacks.push(entry.as_rva(pe).unwrap().0);
                }
            }

            Tls {
                callbacks,
                template: directory.read(pe).unwrap().to_vec(),
                zerofill: directory.size_of_zero_fill,
                index_address: directory.address_of_index.as_rva(pe).unwrap().0,
            }
        });

        let mut names = Vec::new();
        let mut imports = Vec::new();

        if let Ok(directory) = ImportDirectory::parse(pe) {
            for descriptor in directory.descriptors {
                let name = descriptor.get_name(pe).unwrap();

                let module = names.len() as u32;
                names.extend_from_slice(name.as_str().unwrap().as_bytes());
                names.push(0);

                let mut slot = descriptor.first_thunk.0;

                for data in descriptor.get_imports(pe).unwrap() {
                    let symbol = match data {
                        ImportData::ImportByName(name) => {
                            let offset = names.len() as u32;
                            names.extend_from_slice(name.as_bytes());
                            names.push(0);
                            Symbol::Name(offset)
                        }
                        ImportData::Ordinal(ordinal) => Symbol::Ordinal(ordinal as u16),
                    };
                    imports.push(Import {
                        slot,
                        module,
                        symbol,
                    });
                    slot += size_of::<u64>() as u32;
                }
            }
        }

        Image {
            size,
            base,
            entrypoint,
            exceptions_rva,
            exceptions_size,
            subsystem,
            header,
            blob,
            sections,
            relocations,
            tls,
            names,
            imports,
        }
    }
}

fn protection(characteristics: SectionCharacteristics) -> u64 {
    let execute = characteristics.contains(SectionCharacteristics::MEM_EXECUTE);
    let read = characteristics.contains(SectionCharacteristics::MEM_READ);
    let write = characteristics.contains(SectionCharacteristics::MEM_WRITE);

    match (execute, read, write) {
        (true, true, true) => PAGE_EXECUTE_READWRITE,
        (true, true, false) => PAGE_EXECUTE_READ,
        (true, false, _) => PAGE_EXECUTE,
        (false, true, true) => PAGE_READWRITE,
        (false, true, false) => PAGE_READONLY,
        _ => PAGE_NOACCESS,
    }
}

fn generate_loader(engine: &mut Engine, image: &Image) -> Vec<Box<dyn Encode>> {
    let mut instructions = Vec::<Box<dyn Encode>>::new();

    instructions.extend(reserve(0x40));

    instructions.extend(import(engine, ImportDef::VirtualAlloc));
    // lpAddress -> RCX
    instructions.extend(set_register(VMRegister::Rcx, 0));
    // dwSize -> RDX
    instructions.extend(set_register(VMRegister::Rdx, image.size));
    // flAllocationType -> R8
    instructions.extend(set_register(VMRegister::R8, MEM_COMMIT | MEM_RESERVE));
    // flProtect -> R9
    instructions.extend(set_register(VMRegister::R9, PAGE_READWRITE));
    // VirtualAlloc
    instructions.extend(invoke(engine, Some(VMRegister::Rax)));
    instructions.extend(move_register(VMRegister::R13, VMRegister::Rax));

    // Copy headers:
    let header = engine
        .rt
        .lookup(engine.rt.data_labels[&DataDef::VmLoaderHeader]) as i32;

    instructions.extend(compute_memory(
        VMRegister::VImage,
        VMRegister::None,
        1,
        header,
        VMSegment::None,
    ));
    instructions.extend(store_register(VMRegister::Rdx));
    instructions.extend(move_register(VMRegister::R8, VMRegister::R13));
    instructions.extend(foreach(
        engine,
        VMRegister::Rax,
        Bound::Immediate(image.header.len()),
        8,
        |_| {
            let mut body = Vec::<Box<dyn Encode>>::new();
            body.extend(load_memory(
                VMRegister::Rdx,
                VMRegister::Rax,
                1,
                0,
                VMSegment::None,
                VMWidth::Lower64,
            ));
            body.extend(compute_memory(
                VMRegister::R8,
                VMRegister::Rax,
                1,
                0,
                VMSegment::None,
            ));
            body.push(Box::new(StoreMemory {
                width: VMWidth::Lower64,
                keys: Default::default(),
            }));
            body
        },
    ));

    // Decompress sections:
    let blob = engine
        .rt
        .lookup(engine.rt.data_labels[&DataDef::VmLoaderSections]) as i32;

    for section in &image.sections {
        if section.size == 0 {
            continue;
        }

        instructions.extend(import(engine, ImportDef::RtlDecompressBuffer));
        // CompressionFormat -> RCX
        instructions.extend(set_register(VMRegister::Rcx, COMPRESSION_FORMAT_LZNT1));
        // UncompressedBuffer -> RDX
        instructions.extend(compute_memory(
            VMRegister::R13,
            VMRegister::None,
            1,
            section.rva as i32,
            VMSegment::None,
        ));
        instructions.extend(store_register(VMRegister::Rdx));
        // UncompressedBufferSize -> R8
        instructions.extend(set_register(VMRegister::R8, section.size as u64));
        // CompressedBuffer -> R9
        instructions.extend(compute_memory(
            VMRegister::VImage,
            VMRegister::None,
            1,
            blob + section.offset as i32,
            VMSegment::None,
        ));
        instructions.extend(store_register(VMRegister::R9));
        // CompressedBufferSize -> [RSP + ...]
        instructions.extend(store_immediate(
            VMRegister::Rsp,
            VMRegister::None,
            1,
            0x20,
            section.packed as u64,
        ));
        // FinalUncompressedSize -> [RSP + ...]
        instructions.extend(compute_memory(
            VMRegister::Rsp,
            VMRegister::None,
            1,
            0x30,
            VMSegment::None,
        ));
        instructions.extend(compute_memory(
            VMRegister::Rsp,
            VMRegister::None,
            1,
            0x28,
            VMSegment::None,
        ));
        instructions.push(Box::new(StoreMemory {
            width: VMWidth::Lower64,
            keys: Default::default(),
        }));
        // RtlDecompressBuffer
        instructions.extend(invoke(engine, Some(VMRegister::Rax)));
    }

    // Compute relocation delta:
    instructions.extend(load_register(VMRegister::R13));
    instructions.extend(immediate(image.base));
    instructions.extend(sub(None, None));
    instructions.extend(store_register(VMRegister::Rcx));

    // Apply relocations:
    for &rva in &image.relocations {
        instructions.extend(load_memory(
            VMRegister::R13,
            VMRegister::None,
            1,
            rva as i32,
            VMSegment::None,
            VMWidth::Lower64,
        ));
        instructions.extend(load_register(VMRegister::Rcx));
        instructions.extend(add(None, None));
        instructions.extend(compute_memory(
            VMRegister::R13,
            VMRegister::None,
            1,
            rva as i32,
            VMSegment::None,
        ));
        instructions.push(Box::new(StoreMemory {
            width: VMWidth::Lower64,
            keys: Default::default(),
        }));
    }

    // Resolve import address table:
    let names = engine
        .rt
        .lookup(engine.rt.data_labels[&DataDef::VmLoaderNames]) as i32;

    for entry in &image.imports {
        instructions.extend(import(engine, ImportDef::LoadLibraryA));
        // lpLibFileName -> RCX
        instructions.extend(compute_memory(
            VMRegister::VImage,
            VMRegister::None,
            1,
            names + entry.module as i32,
            VMSegment::None,
        ));
        instructions.extend(store_register(VMRegister::Rcx));
        // LoadLibraryA
        instructions.extend(invoke(engine, Some(VMRegister::Rax)));
        instructions.extend(move_register(VMRegister::R14, VMRegister::Rax));

        instructions.extend(import(engine, ImportDef::GetProcAddress));
        // hModule -> RCX
        instructions.extend(move_register(VMRegister::Rcx, VMRegister::R14));

        // lpProcName -> RDX
        match entry.symbol {
            Symbol::Name(offset) => {
                instructions.extend(compute_memory(
                    VMRegister::VImage,
                    VMRegister::None,
                    1,
                    names + offset as i32,
                    VMSegment::None,
                ));
                instructions.extend(store_register(VMRegister::Rdx));
            }
            Symbol::Ordinal(ordinal) => {
                instructions.extend(set_register(VMRegister::Rdx, ordinal as u64));
            }
        }
        // GetProcAddress
        instructions.extend(invoke(engine, Some(VMRegister::Rax)));

        instructions.extend(load_register(VMRegister::Rax));
        instructions.extend(compute_memory(
            VMRegister::R13,
            VMRegister::None,
            1,
            entry.slot as i32,
            VMSegment::None,
        ));
        instructions.push(Box::new(StoreMemory {
            width: VMWidth::Lower64,
            keys: Default::default(),
        }));
    }

    // Register exceptions table:
    if image.exceptions_rva != 0 && image.exceptions_size != 0 {
        let count = (image.exceptions_size / size_of::<RuntimeFunction>() as u32) as u64;

        instructions.extend(import(engine, ImportDef::RtlAddFunctionTable));
        // FunctionTable -> RCX
        instructions.extend(compute_memory(
            VMRegister::R13,
            VMRegister::None,
            1,
            image.exceptions_rva as i32,
            VMSegment::None,
        ));
        instructions.extend(store_register(VMRegister::Rcx));
        // EntryCount -> RDX
        instructions.extend(set_register(VMRegister::Rdx, count));
        // BaseAddress -> R8
        instructions.extend(move_register(VMRegister::R8, VMRegister::R13));
        // RtlAddFunctionTable
        instructions.extend(invoke(engine, Some(VMRegister::Rax)));
    }

    // Restore page protections:
    for section in &image.sections {
        let size = (section.virtual_size + 0xFFF) & !0xFFF;

        instructions.extend(import(engine, ImportDef::VirtualProtect));

        // lpAddress -> RCX
        instructions.extend(compute_memory(
            VMRegister::R13,
            VMRegister::None,
            1,
            section.rva as i32,
            VMSegment::None,
        ));
        instructions.extend(store_register(VMRegister::Rcx));
        // dwSize -> RDX
        instructions.extend(set_register(VMRegister::Rdx, size as u64));
        // flNewProtect -> R8
        instructions.extend(set_register(
            VMRegister::R8,
            protection(section.characteristics),
        ));
        // lpflOldProtect -> R9
        instructions.extend(compute_memory(
            VMRegister::Rsp,
            VMRegister::None,
            1,
            0x20,
            VMSegment::None,
        ));
        instructions.extend(store_register(VMRegister::R9));
        // VirtualProtect
        instructions.extend(invoke(engine, Some(VMRegister::Rax)));
    }

    // Copy the TLS slot index and invoke callbacks:
    if let Some(tls) = &image.tls {
        let index = engine
            .rt
            .lookup(engine.rt.data_labels[&DataDef::VmLoaderTls]) as i32
            + size_of::<ImageTLSDirectory64>() as i32
            + tls.template.len() as i32;

        instructions.extend(load_memory(
            VMRegister::VImage,
            VMRegister::None,
            1,
            index,
            VMSegment::None,
            VMWidth::Lower32,
        ));
        instructions.extend(compute_memory(
            VMRegister::R13,
            VMRegister::None,
            1,
            tls.index_address as i32,
            VMSegment::None,
        ));
        instructions.push(Box::new(StoreMemory {
            width: VMWidth::Lower32,
            keys: Default::default(),
        }));

        for &callback in &tls.callbacks {
            // DllHandle -> RCX
            instructions.extend(move_register(VMRegister::Rcx, VMRegister::R13));
            // Reason -> RDX
            instructions.extend(set_register(VMRegister::Rdx, DLL_PROCESS_ATTACH));
            // Reserved -> R8
            instructions.extend(set_register(VMRegister::R8, 0));

            // Callback address stays on the stack for the call:
            instructions.extend(compute_memory(
                VMRegister::R13,
                VMRegister::None,
                1,
                callback as i32,
                VMSegment::None,
            ));
            instructions.extend(invoke(engine, None));
        }
    }

    instructions.extend(release(0x40));

    // Store mapped image base to the PEB:
    instructions.extend(load_memory(
        VMRegister::None,
        VMRegister::None,
        1,
        0x60,
        VMSegment::Gs,
        VMWidth::Lower64,
    ));
    instructions.extend(store_register(VMRegister::Rax));
    instructions.extend(load_register(VMRegister::R13));
    instructions.extend(compute_memory(
        VMRegister::Rax,
        VMRegister::None,
        1,
        0x10,
        VMSegment::None,
    ));
    instructions.push(Box::new(StoreMemory {
        width: VMWidth::Lower64,
        keys: Default::default(),
    }));

    // Compute original entry point:
    instructions.extend(compute_memory(
        VMRegister::R13,
        VMRegister::None,
        1,
        image.entrypoint as i32,
        VMSegment::None,
    ));
    instructions.extend(store_register(VMRegister::Vg0));

    instructions
}

struct Packer {
    image: Image,
}

impl Protection for Packer {
    fn initialize(&mut self, engine: &mut Engine) {
        engine
            .rt
            .define_data_bytes(DataDef::VmLoaderProgram, &[0u8; 4]);
        engine
            .rt
            .define_data_bytes(DataDef::VmLoaderHeader, &self.image.header);
        engine
            .rt
            .define_data_bytes(DataDef::VmLoaderSections, &self.image.blob);
        engine
            .rt
            .define_data_bytes(DataDef::VmLoaderNames, &self.image.names);

        if let Some(tls) = &self.image.tls {
            let mut data = vec![0u8; size_of::<ImageTLSDirectory64>()];
            data.extend_from_slice(&tls.template);
            data.extend_from_slice(&0u32.to_le_bytes());

            engine.rt.define_data_bytes(DataDef::VmLoaderTls, &data);
            engine
                .rt
                .define_data_bytes(DataDef::VmLoaderRelocations, &[0u8; RELOCATIONS_SIZE]);
        }

        engine.rt.define_data_bytes(DataDef::VmTable, &[]);

        engine.rt.define_data_dword(DataDef::VmCodeStart, 0);
        engine.rt.define_data_dword(DataDef::VmCodeEnd, 0);

        engine.rt.define_data_dword(DataDef::VmAttestationAttest, 0);
        engine.rt.define_data_dword(DataDef::VmAttestationDerive, 0);
        engine
            .rt
            .define_data_dword(DataDef::VmAttestationService, 0);

        let operations = generate_loader(engine, &self.image);

        // Throwaway compilation of the loader to initialize compounds:
        compile(engine, operations, 0, true);

        // Throwaway compilation of the attestation to initialize compounds:
        compile_attestation(engine, 0);
    }

    fn apply(&self, engine: &mut Engine) {
        let operations = generate_loader(engine, &self.image);

        let loader = compile(engine, operations, 0, true);

        let (base, _) = compile_programs(engine, &[loader]);

        write_displacement(engine, DataDef::VmLoaderProgram, base);

        if let Some(tls) = &self.image.tls {
            let origin = engine
                .pe
                .get_nt_headers_64()
                .unwrap()
                .optional_header
                .image_base;

            let (base, offset) = resolve(engine, DataDef::VmLoaderTls);
            let template = base + size_of::<ImageTLSDirectory64>() as u32;
            let index = template + tls.template.len() as u32;

            let directory = ImageTLSDirectory64 {
                start_address_of_raw_data: VA64(origin + template as u64),
                end_address_of_raw_data: VA64(origin + index as u64),
                address_of_index: VA64(origin + index as u64),
                address_of_callbacks: VA64(0),
                size_of_zero_fill: tls.zerofill,
                characteristics: TLSCharacteristics::empty(),
            };

            engine.pe.write_val(offset, &directory).unwrap();

            engine.pe.get_mut_data_directory_table().unwrap()[ImageDirectoryEntry::TLS as usize] =
                ImageDataDirectory {
                    virtual_address: RVA(base),
                    size: size_of::<ImageTLSDirectory64>() as u32,
                };

            let (relocations, _) = resolve(engine, DataDef::VmLoaderRelocations);

            engine.pe.get_mut_data_directory_table().unwrap()
                [ImageDirectoryEntry::BaseReloc as usize] = ImageDataDirectory {
                virtual_address: RVA(relocations),
                size: RELOCATIONS_SIZE as u32,
            };

            let mut directory = RelocationDirectory {
                entries: Vec::new(),
            };

            let fields = [
                offset_of!(ImageTLSDirectory64, start_address_of_raw_data),
                offset_of!(ImageTLSDirectory64, end_address_of_raw_data),
                offset_of!(ImageTLSDirectory64, address_of_index),
            ];

            for field in fields {
                directory
                    .add_relocation(&mut engine.pe, RVA(base + field as u32))
                    .unwrap();
            }
        }

        let entrypoint = engine
            .rt
            .lookup(engine.rt.function_labels[&FnDef::VmLoader]) as u32;

        engine
            .pe
            .get_mut_nt_headers_64_ref()
            .unwrap()
            .optional_header
            .address_of_entry_point = RVA(entrypoint);
    }
}

fn stub(subsystem: u16) -> VecPE {
    let mut pe = VecPE::new_disk(SIZE_OF_HEADERS);

    pe.write_val(0, &ImageDOSHeader::default()).unwrap();

    let e_lfanew = pe.e_lfanew().unwrap();

    let mut headers = ImageNTHeaders64::default();
    headers.file_header.characteristics |= FileCharacteristics::LARGE_ADDRESS_AWARE;
    headers.optional_header.subsystem = subsystem;
    headers.optional_header.size_of_headers = SIZE_OF_HEADERS as u32;
    headers.optional_header.size_of_image = headers.optional_header.section_alignment;

    pe.write_val(e_lfanew.0 as usize, &headers).unwrap();

    pe
}

pub fn pack(input: &Engine) -> Vec<u8> {
    let image = Image::new(&input.pe);

    info!(
        "Packing image 0x{:X} ({} sections, {} relocations, {} imports)",
        image.size,
        image.sections.len(),
        image.relocations.len(),
        image.imports.len(),
    );

    let mut output = Engine::wrap(stub(image.subsystem), input.args);
    output.attach(Packer { image });
    output.execute()
}
