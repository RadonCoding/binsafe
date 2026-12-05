use exe::{
    Buffer, CCharString, ImageDOSHeader, ImageDirectoryEntry, ImageNTHeaders64,
    ImageOptionalHeader64, ImageSectionHeader, ImportData, ImportDirectory, RelocationDirectory,
    RelocationValue, SectionCharacteristics, VecPE, PE, RVA,
};
use logger::info;
use runtime::{
    runtime::{DataDef, FnDef, ImportDef},
    vm::{
        bytecode::{VMRegister, VMSegment, VMWidth},
        encoders::{store_memory::StoreMemory, Encode},
    },
};

use crate::protections::virtualization::compress::compress;
use crate::protections::virtualization::language::*;
use crate::protections::virtualization::{
    compile_attestation, create_attestation, create_bytecode, write_displacement,
};
use crate::protections::Protection;
use crate::{engine::Engine, exceptions::RuntimeFunction};

const SIZE_OF_HEADERS: usize = 0x400;

const MEM_COMMIT: u64 = 0x1000;
const MEM_RESERVE: u64 = 0x2000;

const COMPRESSION_FORMAT_LZNT1: u64 = 0x0002;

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
    names: Vec<u8>,
    imports: Vec<Import>,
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
    instructions.extend(invoke(engine, VMRegister::Rax));
    instructions.extend(load_register(VMRegister::Rax));
    instructions.extend(store_register(VMRegister::R13));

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
    instructions.extend(load_register(VMRegister::R13));
    instructions.extend(store_register(VMRegister::R8));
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
        instructions.extend(invoke(engine, VMRegister::Rax));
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
        instructions.extend(invoke(engine, VMRegister::Rax));
        instructions.extend(load_register(VMRegister::Rax));
        instructions.extend(store_register(VMRegister::R14));

        instructions.extend(import(engine, ImportDef::GetProcAddress));
        // hModule -> RCX
        instructions.extend(load_register(VMRegister::R14));
        instructions.extend(store_register(VMRegister::Rcx));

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
        instructions.extend(invoke(engine, VMRegister::Rax));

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
        instructions.extend(load_register(VMRegister::R13));
        instructions.extend(store_register(VMRegister::R8));
        // RtlAddFunctionTable
        instructions.extend(invoke(engine, VMRegister::Rax));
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
        // ALLOCATE lpflOldProtect
        instructions.extend(compute_memory(
            VMRegister::Rsp,
            VMRegister::None,
            1,
            0x20,
            VMSegment::None,
        ));
        // ALLOCATE lpflOldProtect -> R9
        instructions.extend(store_register(VMRegister::R9));
        // VirtualProtect
        instructions.extend(invoke(engine, VMRegister::Rax));
    }

    instructions.extend(release(0x40));

    // Publish mapped base to the PEB:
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

        engine.rt.define_data_bytes(DataDef::VmTable, &[]);

        engine.rt.define_data_dword(DataDef::VmCodeStart, 0);
        engine.rt.define_data_dword(DataDef::VmCodeEnd, 0);

        engine.rt.define_data_dword(DataDef::VmAttestationAttest, 0);
        engine.rt.define_data_dword(DataDef::VmAttestationDerive, 0);
        engine
            .rt
            .define_data_dword(DataDef::VmAttestationService, 0);

        let operations = generate_loader(engine, &self.image);

        compile_attestation(engine, operations, 0);

        create_attestation(engine, 0);
    }

    fn apply(&self, engine: &mut Engine) {
        let operations = generate_loader(engine, &self.image);

        let loader = compile_attestation(engine, operations, 0);

        let (base, _) = create_bytecode(engine, &[loader]);

        write_displacement(engine, DataDef::VmLoaderProgram, base);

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
